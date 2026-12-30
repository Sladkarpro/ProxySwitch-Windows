// ProxySwitch patch for github.com/sagernet/sing/protocol/http.
package http

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (c *Client) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return c.handshake(ctx, network, dest, 0)
	}
	queuedAt := time.Now()
	queueCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := c.gate.admit(queueCtx, dest)
	cancel()
	queued := time.Since(queuedAt).Round(time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("HTTP CONNECT stage=queue queue=%s: %w", queued, err)
	}
	handshakeCtx, finish := context.WithTimeout(ctx, 10*time.Second)
	conn, err := c.handshake(handshakeCtx, network, dest, queued)
	finish()
	if err != nil {
		c.gate.finish(dest, false)
		return nil, err
	}
	return c.gate.finishStream(dest, conn), nil
}

// A provider pause longer than this would leave the tunnel without new connections.
const maxProviderPause = 2 * time.Minute

// Idle single connections are never closed ahead of the provider limit.
const neverIdle = time.Duration(1<<63 - 1)

// At the provider limit a waiting request may take the slot of a single connection silent this
// long. Messengers and WebSocket clients ping more often, so only abandoned keep-alives qualify.
const singleIdle = 90 * time.Second

// A learned provider limit is kept this long without a new 429; resetting sooner overshoots it.
const limitHeal = 5 * time.Minute

func defaultConnectGate() *connectGate {
	g := newConnectGate(16, 160, 120*time.Millisecond)
	g.retryFile = os.Getenv("PROXYSWITCH_HTTP_RETRY_FILE")
	if g.retryFile != "" {
		if data, err := os.ReadFile(g.retryFile); err == nil {
			if ms, err := strconv.ParseInt(string(data), 10, 64); err == nil {
				g.retryUntil = time.UnixMilli(ms)
				if limit := time.Now().Add(maxProviderPause); g.retryUntil.After(limit) {
					g.retryUntil = limit
				}
			}
		}
		_ = os.Remove(g.retryFile + ".capacity")
	}
	return g
}

func isPriorityDnsDestination(dest M.Socksaddr) bool {
	if dest.Port == 853 {
		return true
	}
	if dest.Port != 443 || !dest.Addr.Is4() {
		return false
	}
	switch dest.Addr.As4() {
	case [4]byte{1, 1, 1, 1}, [4]byte{1, 0, 0, 1}, [4]byte{8, 8, 8, 8}, [4]byte{8, 8, 4, 4}, [4]byte{9, 9, 9, 9}:
		return true
	default:
		return false
	}
}

type connectRequest struct {
	dest M.Socksaddr
	wake chan struct{}
}

type connectGate struct {
	logPolicyClose     func(...any)
	mu                 sync.Mutex
	pending            []*connectRequest
	byDest             map[M.Socksaddr]int
	streams            map[*trackedStream]struct{}
	maxHandshakes      int
	maxWaiting         int
	priorityRun        int
	inflight           int
	established        int
	openLimit          int
	bareStreak         int
	cleanSuccessStreak int
	nextIncrease       time.Time
	spacing            time.Duration
	retryUntil         time.Time
	paceUntil          time.Time
	lastLimited        time.Time
	lastSuccess        time.Time
	backoff            time.Duration
	softIdleThreshold  int
	proactiveDupIdle   time.Duration
	retryFile          string
}

func newConnectGate(maxHandshakes, maxWaiting int, spacing time.Duration) *connectGate {
	return &connectGate{
		byDest:            make(map[M.Socksaddr]int),
		streams:           make(map[*trackedStream]struct{}),
		maxHandshakes:     maxHandshakes,
		maxWaiting:        maxWaiting,
		spacing:           spacing,
		softIdleThreshold: 44,
		proactiveDupIdle:  25 * time.Second,
	}
}

func (g *connectGate) wakeRequest(request *connectRequest) {
	select {
	case request.wake <- struct{}{}:
	default:
	}
}

func (g *connectGate) signal() {
	if len(g.pending) == 0 || g.inflight >= g.maxHandshakes {
		return
	}
	g.wakeRequest(g.nextRequest())
}

func (g *connectGate) streamCounts() (int, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.established, g.openLimit
}

func (g *connectGate) limitFor(dest M.Socksaddr) int {
	if isPriorityDnsDestination(dest) {
		return g.openLimit
	}
	if g.openLimit >= 12 && g.byDest[dest] >= 2 {
		return g.openLimit - 3
	}
	return g.openLimit
}

func (g *connectGate) nextRequest() *connectRequest {
	var choice *connectRequest
	used := g.inflight + g.established
	for _, r := range g.pending {
		if cap := g.limitFor(r.dest); cap > 0 && used >= cap {
			continue
		}
		if isPriorityDnsDestination(r.dest) {
			return r
		}
		if g.priorityRun >= 2 {
			return r
		}
		if choice == nil || g.byDest[r.dest] < g.byDest[choice.dest] {
			choice = r
		}
	}
	if choice != nil {
		return choice
	}
	return g.pending[0]
}

// evictIdleLocked selects up to maxEvict non-evicting idle streams, prioritizing
// destinations with >= 2 open connections (idle >= dupMinIdle), then any stream
// idle >= anyMinIdle. Must be called with g.mu held; callers close returned streams
// after releasing g.mu.
func (g *connectGate) evictIdleLocked(now time.Time, maxEvict int, anyMinIdle, dupMinIdle time.Duration) []*trackedStream {
	if maxEvict <= 0 || len(g.streams) == 0 {
		return nil
	}
	type candidate struct {
		stream *trackedStream
		idle   time.Duration
		count  int
	}
	rem := maps.Clone(g.byDest)
	var dups []candidate
	var singles []candidate
	for s := range g.streams {
		if s.evicting {
			rem[s.dest]--
			continue
		}
		if anyMinIdle == neverIdle && isPriorityDnsDestination(s.dest) {
			continue
		}
		idle := now.Sub(time.Unix(0, s.lastActive.Load()))
		cnt := rem[s.dest]
		if cnt >= 2 && idle >= dupMinIdle {
			dups = append(dups, candidate{stream: s, idle: idle, count: cnt})
		} else if idle >= anyMinIdle {
			singles = append(singles, candidate{stream: s, idle: idle, count: cnt})
		}
	}
	slices.SortFunc(dups, func(a, b candidate) int {
		if c := cmp.Compare(b.count, a.count); c != 0 {
			return c
		}
		return cmp.Compare(b.idle, a.idle)
	})
	slices.SortFunc(singles, func(a, b candidate) int {
		return cmp.Compare(b.idle, a.idle)
	})
	var chosen []*trackedStream
	for _, c := range dups {
		if len(chosen) >= maxEvict {
			break
		}
		if rem[c.stream.dest] < 2 {
			// Reclassify to singles if prior picks left only one stream for this dest
			if c.idle >= anyMinIdle {
				singles = append(singles, c)
			}
			continue
		}
		c.stream.evicting = true
		rem[c.stream.dest]--
		chosen = append(chosen, c.stream)
	}
	if len(chosen) < maxEvict && len(singles) > 0 {
		slices.SortFunc(singles, func(a, b candidate) int {
			return cmp.Compare(b.idle, a.idle)
		})
		for _, c := range singles {
			if len(chosen) >= maxEvict {
				break
			}
			if c.stream.evicting {
				continue
			}
			c.stream.evicting = true
			rem[c.stream.dest]--
			chosen = append(chosen, c.stream)
		}
	}
	return chosen
}

func closeStreams(victims []*trackedStream, reason string) {
	for _, s := range victims {
		_ = s.closeWithReason(reason)
	}
}

func (g *connectGate) admit(ctx context.Context, dest M.Socksaddr) error {
	g.mu.Lock()
	if len(g.pending) >= g.maxWaiting {
		g.mu.Unlock()
		return errors.New("HTTP CONNECT queue is full")
	}
	request := &connectRequest{
		dest: dest,
		wake: make(chan struct{}, 1),
	}
	g.pending = append(g.pending, request)
	g.signal()
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
		for i, r := range g.pending {
			if r == request {
				g.pending = append(g.pending[:i], g.pending[i+1:]...)
				break
			}
		}
		g.signal()
		g.mu.Unlock()
	}()
	proactiveTrimmed := false
	for ctx.Err() == nil {
		var wake <-chan time.Time
		if g.inflight < g.maxHandshakes {
			head := g.nextRequest()
			if head == request {
				now := time.Now()
				if g.openLimit > 0 && !g.lastLimited.IsZero() && now.Sub(g.lastLimited) >= limitHeal && g.lastSuccess.After(g.lastLimited) {
					g.openLimit = 0
				}
				ready := g.retryUntil
				if g.paceUntil.After(ready) {
					ready = g.paceUntil
				}
				cap := g.limitFor(dest)
				full := cap > 0 && g.established+g.inflight >= cap
				if full {
					needed := max(1, g.established+g.inflight-cap+1)
					if victims := g.evictIdleLocked(now, needed, singleIdle, 5*time.Second); len(victims) > 0 {
						before := g.established
						g.mu.Unlock()
						closeStreams(victims, "provider_capacity")
						g.mu.Lock()
						if g.established < before {
							continue
						}
					}
					if g.nextIncrease.After(ready) {
						ready = g.nextIncrease
					}
				} else if !proactiveTrimmed && !ready.After(now) && g.softIdleThreshold > 0 && g.established >= g.softIdleThreshold {
					proactiveTrimmed = true
					if victims := g.evictIdleLocked(now, 4, neverIdle, g.proactiveDupIdle); len(victims) > 0 {
						g.mu.Unlock()
						closeStreams(victims, "idle_duplicate")
						g.mu.Lock()
						continue
					}
				}
				if wait := ready.Sub(now); wait > 0 {
					if timer == nil {
						timer = time.NewTimer(wait)
					} else {
						timer.Reset(wait)
					}
					wake = timer.C
				} else {
					if full {
						if g.openLimit < 10 {
							g.openLimit++
						} else {
							g.openLimit += 2
						}
						g.nextIncrease = now.Add(10 * time.Second)
					}
					var interval time.Duration
					if !g.lastLimited.IsZero() && now.Sub(g.lastLimited) < 20*time.Second && g.cleanSuccessStreak < 3 {
						interval = g.spacing
						if g.openLimit == 0 {
							interval += g.spacing / 2
						}
					}
					g.paceUntil = now.Add(interval)
					g.priorityRun = (g.priorityRun + 1) % 3
					g.inflight++
					g.byDest[dest]++
					return nil
				}
			} else {
				g.wakeRequest(head)
			}
		}
		g.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-request.wake:
		case <-wake:
		}
		if timer != nil {
			timer.Stop()
		}
		g.mu.Lock()
	}
	return ctx.Err()
}

func (g *connectGate) forget(dest M.Socksaddr) {
	g.byDest[dest]--
	if g.byDest[dest] == 0 {
		delete(g.byDest, dest)
	}
}

func (g *connectGate) recordHandshakeSuccess(now time.Time) {
	g.established++
	g.cleanSuccessStreak++
	g.lastSuccess = now
	if g.cleanSuccessStreak >= 3 {
		g.paceUntil = time.Time{}
	}
}

func (g *connectGate) finish(dest M.Socksaddr, success bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inflight--
	if success {
		g.recordHandshakeSuccess(time.Now())
	} else {
		g.cleanSuccessStreak = 0
		g.forget(dest)
	}
	g.signal()
}

func (g *connectGate) finishStream(dest M.Socksaddr, conn net.Conn) *trackedStream {
	now := time.Now()
	ts := &trackedStream{Conn: conn, gate: g, dest: dest}
	ts.lastActive.Store(now.UnixNano())
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inflight--
	g.recordHandshakeSuccess(now)
	// No streak reset here: at the account limit successes interleave with 429s.
	if g.streams == nil {
		g.streams = make(map[*trackedStream]struct{})
	}
	g.streams[ts] = struct{}{}
	g.signal()
	return ts
}

const touchCoalesceNanos = int64(250 * time.Millisecond)

type trackedStream struct {
	net.Conn
	gate       *connectGate
	dest       M.Socksaddr
	_          [40]byte
	lastActive atomic.Int64
	_          [56]byte
	evicting   bool
	once       sync.Once
}

func (c *trackedStream) touch(n int64) {
	if n > 0 {
		now := time.Now().UnixNano()
		if now-c.lastActive.Load() >= touchCoalesceNanos {
			c.lastActive.Store(now)
		}
	}
}

func (c *trackedStream) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.touch(int64(n))
	return n, err
}

func (c *trackedStream) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.touch(int64(n))
	return n, err
}

func (c *trackedStream) UnwrapReader() (io.Reader, []N.CountFunc) {
	return c.Conn, []N.CountFunc{c.touch}
}

func (c *trackedStream) UnwrapWriter() (io.Writer, []N.CountFunc) {
	return c.Conn, []N.CountFunc{c.touch}
}

func (c *trackedStream) Upstream() any           { return c.Conn }
func (c *trackedStream) ReaderReplaceable() bool { return true }
func (c *trackedStream) WriterReplaceable() bool { return true }

func (c *trackedStream) Close() error {
	return c.closeWithReason("")
}

func (c *trackedStream) closeWithReason(reason string) error {
	var err error = net.ErrClosed
	c.once.Do(func() {
		err = c.Conn.Close()
		g := c.gate
		g.mu.Lock()
		delete(g.streams, c)
		g.established--
		g.forget(c.dest)
		g.signal()
		g.mu.Unlock()
		if reason != "" && g.logPolicyClose != nil {
			idle := time.Since(time.Unix(0, c.lastActive.Load())).Round(time.Millisecond)
			g.logPolicyClose("HTTP CONNECT closed reason=", reason, " destination=", c.dest, " idle=", idle)
		}
	})
	return err
}

func retryDelay(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.ParseUint(value, 10, 63); err == nil {
		const maxDuration = time.Duration(1<<63 - 1)
		if seconds > uint64(maxDuration/time.Second) {
			return maxDuration
		}
		return time.Duration(seconds) * time.Second
	}
	when, err := http.ParseTime(value)
	if err != nil || !when.After(now) {
		return 0
	}
	return when.Sub(now)
}

// Log only a recognized reason, never arbitrary provider text or headers.
func limitHint(response *http.Response, conn net.Conn) string {
	// Webshare reports the reason in a header whose name is not documented; match the token anywhere.
	for _, values := range response.Header {
		for _, value := range values {
			if strings.Contains(strings.ToLower(value), "client_connect_high_concurrency") {
				return "concurrent connections"
			}
		}
	}
	if response.Body == nil {
		return "unspecified"
	}
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	body, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
	msg := strings.ToLower(string(body))
	switch {
	case strings.Contains(msg, "too many connections"), strings.Contains(msg, "concurren"), strings.Contains(msg, "одновремен"):
		return "concurrent connections"
	case strings.Contains(msg, "requests per"), strings.Contains(msg, "request rate"), strings.Contains(msg, "per minute"), strings.Contains(msg, "per second"):
		return "request rate"
	case strings.Contains(msg, "bandwidth"), strings.Contains(msg, "traffic quota"):
		return "traffic quota"
	default:
		return "unspecified"
	}
}

// Header names only, never values: they show how the provider delivers its reason.
func headerNames(header http.Header) string {
	names := slices.Sorted(maps.Keys(header))
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, " ")
}

func (g *connectGate) limited(retryAfter, reason string) time.Duration {
	g.mu.Lock()
	now := time.Now()
	if now.Sub(g.lastLimited) > time.Minute || g.lastSuccess.After(g.lastLimited) {
		g.backoff = 2 * time.Second
	} else if now.Sub(g.lastLimited) >= g.backoff {
		g.backoff = min(2*g.backoff, 16*time.Second)
	}
	if g.lastLimited.IsZero() || now.Sub(g.lastLimited) > 20*time.Second {
		g.bareStreak = 0
	}
	g.lastLimited = now
	g.cleanSuccessStreak = 0

	var victims []*trackedStream
	if reason == "concurrent connections" {
		victims = g.evictIdleLocked(now, 4, singleIdle, 5*time.Second)
		remaining := g.established - len(victims)
		observed := max(1, remaining-1)
		if g.openLimit == 0 || observed < g.openLimit {
			g.openLimit = observed
		}
		g.nextIncrease = now.Add(15 * time.Second)
	} else if reason == "unspecified" {
		// First try reclaiming idle keep-alive sockets before throttling new requests.
		// Never treat a single bare 429 or a low local socket count as an account limit.
		victims = g.evictIdleLocked(now, 4, singleIdle, 5*time.Second)
		g.bareStreak++
		if g.bareStreak >= 2 {
			remaining := g.established - len(victims)
			if remaining >= 16 {
				observed := max(12, remaining-1)
				if g.openLimit == 0 || observed < g.openLimit {
					g.openLimit = observed
				}
				g.nextIncrease = now.Add(12 * time.Second)
			}
		}
	}

	g.signal()
	wait := max(g.backoff, min(retryDelay(retryAfter, now), maxProviderPause))
	retryFile := ""
	deadlineValue := ""
	if deadline := now.Add(wait); deadline.After(g.retryUntil) {
		g.retryUntil = deadline
		if g.retryFile != "" {
			retryFile = g.retryFile
			deadlineValue = strconv.FormatInt(deadline.UnixMilli(), 10)
		}
	}
	pause := g.retryUntil.Sub(now)
	g.mu.Unlock()

	if retryFile != "" {
		storeLimit(retryFile, deadlineValue)
	}
	closeStreams(victims, "provider_429")
	return pause
}

var retryFileMu sync.Mutex

func storeLimit(path, value string) {
	retryFileMu.Lock()
	defer retryFileMu.Unlock()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(value), 0600); err == nil {
		_ = os.Rename(tmp, path)
	}
}
