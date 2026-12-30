package http

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Script only the upstream CONNECT response. The complete production client
// still writes the request, reads the headers and returns the data stream.
type testProxy struct {
	N.Dialer
	attempts    int
	concurrency bool
}

func (p *testProxy) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	client, server := net.Pipe()
	p.attempts++
	attempt := p.attempts
	go func() {
		defer server.Close()
		request, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil || request.Method != http.MethodConnect {
			return
		}
		if attempt == 2 {
			if p.concurrency {
				fmt.Fprint(server, "HTTP/1.1 429 Too Many Requests\r\nX-Webshare-Error-Reason: client_connect_high_concurrency\r\nRetry-After: 6\r\nContent-Length: 0\r\n\r\n")
				return
			}
			fmt.Fprint(server, "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 6\r\n\r\n")
			return
		}
		fmt.Fprint(server, "HTTP/1.1 200 OK\r\n\r\n")
		io.Copy(server, server)
	}()
	return client, nil
}

func TestConnectRespectsProviderDelayAndKeepsOpenStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proxy := &testProxy{}
		c := NewClient(Options{Dialer: proxy})
		c.gate = newConnectGate(1, 8, 100*time.Millisecond)
		dest := M.ParseSocksaddr("example.org:443")
		dial := func() (net.Conn, error) { return c.DialContext(t.Context(), "tcp", dest) }
		start := time.Now()
		first, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		_, err = dial()
		// No pacing before the provider has refused anything.
		if err == nil || !strings.Contains(err.Error(), "429") || time.Since(start) != 0 {
			t.Fatalf("second handshake: elapsed=%v, error=%v", time.Since(start), err)
		}
		limitedAt := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err = c.DialContext(ctx, "tcp", dest)
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "stage=queue queue=1s") || proxy.attempts != 2 {
			t.Fatalf("canceled wait dialed the provider: %v, %d attempts", err, proxy.attempts)
		}
		if _, err = io.WriteString(first, "ok"); err != nil {
			t.Fatal(err)
		}
		echo := make([]byte, 2)
		if _, err = io.ReadFull(first, echo); err != nil || string(echo) != "ok" {
			t.Fatalf("active stream during cooldown: %q %v", echo, err)
		}
		third, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		defer third.Close()
		if time.Since(limitedAt) != 6*time.Second || proxy.attempts != 3 {
			t.Fatalf("retry after %v, %d upstream attempts", time.Since(limitedAt), proxy.attempts)
		}
	})
}

func TestConnectQueueBoundsConcurrentHandshakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(1, 1, time.Second)
		dest := M.ParseSocksaddr("example.org:443")
		if err := g.admit(t.Context(), dest); err != nil {
			t.Fatal(err)
		}
		resumed := make(chan error, 1)
		go func() { resumed <- g.admit(t.Context(), dest) }()
		synctest.Wait()
		if err := g.admit(t.Context(), dest); err == nil {
			t.Fatal("accepted excess queued request")
		}
		g.finish(dest, false)
		if err := <-resumed; err != nil {
			t.Fatal(err)
		}
		if g.inflight != 1 {
			t.Fatal("next handshake has no slot")
		}
		g.finish(dest, false)
	})
}

func TestConnectFallbackAndHTTPDate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := defaultConnectGate()
		if wait := g.limited("", "unspecified"); wait != 2*time.Second {
			t.Fatal(wait)
		}
		time.Sleep(2 * time.Second)
		if wait := g.limited("bad", "unspecified"); wait != 4*time.Second {
			t.Fatal(wait)
		}
		deadline := time.Now().Add(2 * time.Minute)
		if wait := g.limited(deadline.UTC().Format(http.TimeFormat), "unspecified"); wait != 2*time.Minute {
			t.Fatal(wait)
		}
		if wait := g.limited("1", "unspecified"); wait != 2*time.Minute {
			t.Fatal("shorter header cleared the cooldown", wait)
		}
	})
}

func TestProviderDeadlineSurvivesNewEngine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provider.retry")
	t.Setenv("PROXYSWITCH_HTTP_RETRY_FILE", path)
	// Seed a stale capacity file from an earlier version to verify startup purges it.
	storeLimit(path+".capacity", fmt.Sprintf("7 %d", time.Now().Add(30*time.Minute).UnixMilli()))
	first := defaultConnectGate()
	if first.openLimit != 0 {
		t.Fatalf("stale capacity file should not set openLimit, got %d", first.openLimit)
	}
	if _, err := os.Stat(path + ".capacity"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale capacity file removed, stat err=%v", err)
	}
	first.limited("120", "unspecified")
	second := defaultConnectGate()
	if second.retryUntil.UnixMilli() != first.retryUntil.UnixMilli() {
		t.Fatal("new client lost provider deadline")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := second.admit(ctx, M.ParseSocksaddr("example.org:443")); !errors.Is(err, context.Canceled) || second.inflight != 0 {
		t.Fatalf("canceled queued connection: %v, handshakes=%d", err, second.inflight)
	}
}

func TestConcurrencyResponseWaitsForARealStreamToClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proxy := &testProxy{concurrency: true}
		c := NewClient(Options{Dialer: proxy})
		c.gate = newConnectGate(2, 10, time.Millisecond)
		dest := M.ParseSocksaddr("example.org:443")
		first, err := c.DialContext(t.Context(), "tcp", dest)
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		_, err = c.DialContext(t.Context(), "tcp", dest)
		if err == nil || c.gate.openLimit != 1 {
			t.Fatal(err, c.gate.openLimit)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		_, err = c.DialContext(ctx, "tcp", dest)
		if !errors.Is(err, context.DeadlineExceeded) || proxy.attempts != 2 {
			t.Fatal("attempt made while provider concurrency saturated", err, proxy.attempts)
		}
		first.Close()
		third, err := c.DialContext(t.Context(), "tcp", dest)
		if err != nil {
			t.Fatal(err)
		}
		third.Close()
		if proxy.attempts != 3 || c.gate.established != 0 || len(c.gate.byDest) != 0 {
			t.Fatal("stream accounting after close")
		}
	})
}

func TestQueuedSitesBothMakeProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(1, 8, time.Millisecond)
		hot := M.ParseSocksaddr("192.0.2.1:443")
		if err := g.admit(t.Context(), hot); err != nil {
			t.Fatal(err)
		}
		order := make(chan int, 4)
		for i, addr := range []string{"192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443", "192.0.2.4:443"} {
			dest := M.ParseSocksaddr(addr)
			go func() {
				if err := g.admit(t.Context(), dest); err != nil {
					return
				}
				order <- i
				g.finish(dest, true)
			}()
			synctest.Wait()
		}
		g.finish(hot, true)
		// The first connection to 'hot' already used one priority turn.
		for _, expected := range []int{1, 0, 2, 3} {
			if got := <-order; got != expected {
				t.Fatal(got, expected)
			}
		}
	})
}

func openTestStream(t *testing.T, g *connectGate, dest M.Socksaddr) (*trackedStream, net.Conn) {
	t.Helper()
	if err := g.admit(t.Context(), dest); err != nil {
		t.Fatal(err)
	}
	client, peer := net.Pipe()
	return g.finishStream(dest, client), peer
}

func TestSingleBare429DoesNotSetLimitOrPersistCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "provider.retry")
		t.Setenv("PROXYSWITCH_HTTP_RETRY_FILE", path)
		g := defaultConnectGate()
		g.spacing = 0

		hot := M.ParseSocksaddr("192.0.2.1:443")
		var peers []net.Conn
		var streams []*trackedStream
		for range 10 {
			s, p := openTestStream(t, g, hot)
			streams = append(streams, s)
			peers = append(peers, p)
		}
		defer func() {
			for i := range streams {
				streams[i].Close()
				peers[i].Close()
			}
		}()

		wait := g.limited("", "unspecified")
		if wait != 2*time.Second || g.openLimit != 0 {
			t.Fatalf("single bare 429 at 10 streams must not cap local limit: wait=%v openLimit=%d", wait, g.openLimit)
		}
		if _, err := os.Stat(path + ".capacity"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected .capacity file written: err=%v", err)
		}
		time.Sleep(2 * time.Second)
		fresh := M.ParseSocksaddr("192.0.2.2:443")
		s, p := openTestStream(t, g, fresh)
		s.Close()
		p.Close()
	})
}

func TestBare429EvictsIdleDuplicatesAndPreservesActiveStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(4, 128, 0)
		g.softIdleThreshold = 0 // test explicit 429 eviction in isolation
		hot := M.ParseSocksaddr("192.0.2.1:443")
		other := M.ParseSocksaddr("192.0.2.2:443")

		var idleStreams []*trackedStream
		var peers []net.Conn
		for range 4 {
			s, p := openTestStream(t, g, hot)
			idleStreams = append(idleStreams, s)
			peers = append(peers, p)
		}
		activeDirect, activeDirectPeer := openTestStream(t, g, hot)
		activeZeroCopy, activeZeroCopyPeer := openTestStream(t, g, other)
		defer func() {
			for i := range idleStreams {
				idleStreams[i].Close()
				peers[i].Close()
			}
			activeDirect.Close()
			activeDirectPeer.Close()
			activeZeroCopy.Close()
			activeZeroCopyPeer.Close()
		}()

		// Advance 6s so idle duplicates qualify (>= 5s), while active streams transfer data.
		time.Sleep(6 * time.Second)
		go func() {
			buf := make([]byte, 4)
			_, _ = io.ReadFull(activeDirectPeer, buf)
		}()
		if _, err := io.WriteString(activeDirect, "ping"); err != nil {
			t.Fatal(err)
		}
		// Simulate sing/common/bufio zero-copy ReadCounter callback on activeZeroCopy.
		_, counters := activeZeroCopy.UnwrapReader()
		if len(counters) != 1 {
			t.Fatalf("expected 1 ReadCounter callback, got %d", len(counters))
		}
		counters[0](128)

		wait := g.limited("", "unspecified")
		if wait != 2*time.Second {
			t.Fatalf("unexpected wait: %v", wait)
		}
		if g.established != 2 || g.openLimit != 0 {
			t.Fatalf("expected 4 idle duplicates evicted leaving 2 active streams and openLimit=0, got established=%d openLimit=%d", g.established, g.openLimit)
		}
		if _, ok := g.streams[activeDirect]; !ok {
			t.Fatal("active direct stream was evicted")
		}
		if _, ok := g.streams[activeZeroCopy]; !ok {
			t.Fatal("active zero-copy stream was evicted")
		}
	})
}

func TestRepeatedBare429SetsFloorAtTwelveAndSelfHeals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(4, 128, 0)
		g.softIdleThreshold = 0
		hot := M.ParseSocksaddr("192.0.2.1:443")

		var streams []*trackedStream
		var peers []net.Conn
		for range 20 {
			s, p := openTestStream(t, g, hot)
			streams = append(streams, s)
			peers = append(peers, p)
		}
		defer func() {
			for i := range streams {
				streams[i].Close()
				peers[i].Close()
			}
		}()

		// All streams are fresh (0s idle) -> first bare 429 must not cap.
		if wait := g.limited("", "unspecified"); wait != 2*time.Second || g.openLimit != 0 {
			t.Fatalf("first bare 429: wait=%v openLimit=%d", wait, g.openLimit)
		}
		time.Sleep(2 * time.Second)

		// Second consecutive bare 429 while all 20 streams stay active sets temporary cap >= 12.
		if wait := g.limited("", "unspecified"); wait != 4*time.Second || g.openLimit != 19 {
			t.Fatalf("second bare 429: wait=%v openLimit=%d", wait, g.openLimit)
		}

		// Busy site (limitFor = 19-3 = 16) is blocked until nextIncrease.
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		hotDone := make(chan error, 1)
		go func() { hotDone <- g.admit(ctx, hot) }()
		synctest.Wait()

		// Free 2 streams -> established = 18 < openLimit (19), so fresh site can still connect.
		// Keep the remaining streams active (< 5s idle) so hot cannot trigger idle eviction.
		streams[0].Close()
		peers[0].Close()
		streams[1].Close()
		peers[1].Close()
		time.Sleep(2 * time.Second)
		for _, s := range streams[2:] {
			_, counters := s.UnwrapReader()
			counters[0](1)
		}
		time.Sleep(2 * time.Second)

		fresh := M.ParseSocksaddr("192.0.2.2:443")
		if err := g.admit(t.Context(), fresh); err != nil {
			t.Fatalf("fresh site blocked despite reserved capacity: %v", err)
		}
		g.finish(fresh, true)
		if err := <-hotDone; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("busy site consumed reserved slots: %v", err)
		}

		// A minute of clean traffic keeps the learned limit; dropping it overshoots the provider.
		time.Sleep(time.Minute)
		if err := g.admit(t.Context(), fresh); err != nil {
			t.Fatal(err)
		}
		g.finish(fresh, true)
		if g.openLimit == 0 {
			t.Fatal("learned limit dropped a minute after the last 429")
		}

		// After limitHeal with a clean success after lastLimited, openLimit resets to 0.
		time.Sleep(limitHeal)
		if err := g.admit(t.Context(), fresh); err != nil {
			t.Fatal(err)
		}
		g.finish(fresh, true)
		if g.openLimit != 0 {
			t.Fatalf("expected openLimit reset after a clean recovery, got %d", g.openLimit)
		}
	})
}

func TestBare429StreakSurvivesInterleavedSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(4, 128, 0)
		g.softIdleThreshold = 0
		hot := M.ParseSocksaddr("192.0.2.1:443")
		var streams []*trackedStream
		var peers []net.Conn
		for range 20 {
			s, p := openTestStream(t, g, hot)
			streams = append(streams, s)
			peers = append(peers, p)
		}
		defer func() {
			for i := range streams {
				streams[i].Close()
				peers[i].Close()
			}
		}()
		g.limited("", "unspecified")
		time.Sleep(2 * time.Second)
		s, p := openTestStream(t, g, M.ParseSocksaddr("192.0.2.2:443"))
		s.Close()
		p.Close()
		g.limited("", "unspecified")
		if g.openLimit != 19 {
			t.Fatalf("a success between two bare 429s cleared the streak: openLimit=%d", g.openLimit)
		}
	})
}

func TestProviderPauseIsCapped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "provider.retry")
		t.Setenv("PROXYSWITCH_HTTP_RETRY_FILE", path)
		if wait := defaultConnectGate().limited("3600", "unspecified"); wait != maxProviderPause {
			t.Fatalf("Retry-After 3600 paused for %v", wait)
		}
		storeLimit(path, fmt.Sprint(time.Now().Add(time.Hour).UnixMilli()))
		if left := time.Until(defaultConnectGate().retryUntil); left != maxProviderPause {
			t.Fatalf("stored deadline not capped: %v", left)
		}
	})
}

func TestOnlyALongSilentSingleConnectionGivesWayAtTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(4, 128, 0)
		g.softIdleThreshold = 0
		s, p := openTestStream(t, g, M.ParseSocksaddr("192.0.2.9:443"))
		defer func() {
			s.Close()
			p.Close()
		}()
		time.Sleep(time.Minute)
		g.limited("", "concurrent connections")
		if _, ok := g.streams[s]; !ok {
			t.Fatal("a single connection silent for a minute was closed")
		}
		time.Sleep(time.Minute)
		g.limited("", "concurrent connections")
		if _, ok := g.streams[s]; ok {
			t.Fatal("a single connection silent for two minutes kept the slot")
		}
	})
}

func TestConcurrencyReasonFromAnyHeaderAndOnlyNamesLogged(t *testing.T) {
	limited := &http.Response{Header: http.Header{
		"X-Proxy-Error": {"Client_Connect_High_Concurrency"},
		"Retry-After":   {"2"},
	}}
	if hint := limitHint(limited, nil); hint != "concurrent connections" {
		t.Fatal(hint)
	}
	if names := headerNames(limited.Header); names != "Retry-After X-Proxy-Error" {
		t.Fatal(names)
	}
	bare := &http.Response{Header: http.Header{"Retry-After": {"2"}}}
	if hint := limitHint(bare, nil); hint != "unspecified" {
		t.Fatal(hint)
	}
	if names := headerNames(http.Header{}); names != "none" {
		t.Fatal(names)
	}
}

func TestProactiveIdleTrimmingPreservesActiveStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(4, 128, 0)
		var closures []string
		g.logPolicyClose = func(parts ...any) { closures = append(closures, fmt.Sprint(parts...)) }
		g.softIdleThreshold = 6
		g.proactiveDupIdle = 5 * time.Second

		hot := M.ParseSocksaddr("192.0.2.1:443")
		push := M.ParseSocksaddr("192.0.2.2:443")

		var dups []*trackedStream
		var peers []net.Conn
		for range 5 {
			s, p := openTestStream(t, g, hot)
			dups = append(dups, s)
			peers = append(peers, p)
		}
		pushStream, pushPeer := openTestStream(t, g, push)
		defer func() {
			for i := range dups {
				dups[i].Close()
				peers[i].Close()
			}
			pushStream.Close()
			pushPeer.Close()
		}()

		time.Sleep(6 * time.Second)
		// Keep one hot duplicate active; the remaining 4 duplicates are idle.
		_, counters := dups[0].UnwrapWriter()
		counters[0](64)

		// Admitting a new connection above softIdleThreshold trims idle duplicates
		// while preserving the single quiet push stream and the active duplicate.
		fresh := M.ParseSocksaddr("192.0.2.3:443")
		s, p := openTestStream(t, g, fresh)
		defer func() {
			s.Close()
			p.Close()
		}()

		if _, ok := g.streams[pushStream]; !ok {
			t.Fatal("single-connection push stream was proactively evicted at 6s")
		}
		if _, ok := g.streams[dups[0]]; !ok {
			t.Fatal("active duplicate stream was proactively evicted")
		}
		if g.established != 3 {
			t.Fatalf("expected 3 remaining streams (1 active hot, 1 push, 1 fresh), got %d", g.established)
		}
		if len(closures) != 4 || !strings.Contains(closures[0], "reason=idle_duplicate") {
			t.Fatal(closures)
		}
	})
}

type stalledProxy struct {
	N.Dialer
	stage string
}

func (p stalledProxy) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	if p.stage == "proxy_tcp" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		if p.stage == "connect_response" {
			_, _ = http.ReadRequest(bufio.NewReader(server))
		}
		<-ctx.Done()
	}()
	return client, nil
}

func TestConnectTimeoutNamesTheFailedStage(t *testing.T) {
	for _, stage := range []string{"proxy_tcp", "connect_write", "connect_response"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := NewClient(Options{Dialer: stalledProxy{stage: stage}})
				_, err := client.DialContext(t.Context(), "tcp", M.ParseSocksaddr("example.org:443"))
				if err == nil || !strings.Contains(err.Error(), "stage="+stage+" ") || !strings.Contains(err.Error(), "stage_elapsed=10s") {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestPriorityDnsJumpsAheadOfQueuedBrowserRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(1, 16, 0)
		busy := M.ParseSocksaddr("192.0.2.1:443")
		if err := g.admit(t.Context(), busy); err != nil {
			t.Fatal(err)
		}
		order := make(chan string, 4)
		for _, target := range []string{"192.0.2.2:443", "192.0.2.3:443", "1.1.1.1:443", "9.9.9.9:853"} {
			dest := M.ParseSocksaddr(target)
			go func() {
				if err := g.admit(t.Context(), dest); err != nil {
					return
				}
				order <- target
				g.finish(dest, true)
			}()
			synctest.Wait()
		}
		g.finish(busy, true)
		if first := <-order; first != "1.1.1.1:443" {
			t.Fatalf("expected DoH DNS first, got %s", first)
		}
		if second := <-order; second != "192.0.2.2:443" {
			t.Fatalf("expected oldest queued browser request on its turn, got %s", second)
		}
	})
}

func TestInflightSuccessesPreserveProviderDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(4, 16, 120*time.Millisecond)
		dest := M.ParseSocksaddr("192.0.2.10:443")
		for range 3 {
			if err := g.admit(t.Context(), dest); err != nil {
				t.Fatal(err)
			}
		}
		limitedAt := time.Now()
		g.limited("4", "request rate")
		time.Sleep(3900 * time.Millisecond)
		for range 3 {
			client, peer := net.Pipe()
			g.finishStream(dest, client).Close()
			peer.Close()
		}
		if err := g.admit(t.Context(), dest); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(limitedAt); elapsed != 4*time.Second {
			t.Fatalf("next request after %v, provider requested 4s", elapsed)
		}
	})
}

func TestPacingClearsAfterThreeConsecutiveCleanHandshakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newConnectGate(4, 16, 120*time.Millisecond)
		dest := M.ParseSocksaddr("192.0.2.10:443")
		g.limited("", "unspecified")
		time.Sleep(2 * time.Second)
		for range 3 {
			if err := g.admit(t.Context(), dest); err != nil {
				t.Fatal(err)
			}
			g.finish(dest, true)
		}
		started := time.Now()
		if err := g.admit(t.Context(), dest); err != nil {
			t.Fatal(err)
		}
		g.finish(dest, true)
		if elapsed := time.Since(started); elapsed != 0 {
			t.Fatalf("expected pacing cleared after 3 clean handshakes, waited %v", elapsed)
		}
	})
}
