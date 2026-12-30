// ProxySwitch patch for github.com/sagernet/sing-box/route.
package route

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

const (
	initialWatchBufferSize = 4096
	maxWatchPreRead        = 16 * 1024
)

func precheckHTTPClient(conn net.Conn, port uint16) (*buf.Buffer, error) {
	if err := N.ReportConnHandshakeSuccess(conn, conn); err != nil {
		return nil, err
	}
	if port != 80 && port != 443 {
		return nil, nil
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return nil, err
	}
	initialBuf := buf.NewSize(initialWatchBufferSize)
	n, err := initialBuf.ReadOnceFrom(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if n > 0 {
		return initialBuf, nil
	}
	initialBuf.Release()
	if E.IsTimeout(err) {
		return nil, nil
	}
	return nil, err
}

func watchHTTPClient(ctx context.Context, conn net.Conn, port uint16) (context.Context, func(error) (net.Conn, bool), error) {
	cachedBuf, err := precheckHTTPClient(conn, port)
	if err != nil {
		return nil, nil, err
	}
	dialCtx, cancelDial := context.WithCancel(ctx)
	var stopped atomic.Bool
	var clientClosed bool
	done := make(chan struct{})

	go func() {
		defer close(done)
		for !stopped.Load() {
			currentLen := 0
			if cachedBuf != nil {
				currentLen = cachedBuf.Len()
			}
			if currentLen >= maxWatchPreRead {
				return
			}
			if cachedBuf == nil {
				cachedBuf = buf.NewSize(initialWatchBufferSize)
			} else if cachedBuf.FreeLen() == 0 {
				nextSize := min(cachedBuf.Cap()*2, maxWatchPreRead)
				grown := buf.NewSize(nextSize)
				_, _ = grown.Write(cachedBuf.Bytes())
				cachedBuf.Release()
				cachedBuf = grown
			}
			freeSlice := cachedBuf.FreeBytes()
			maxMore := maxWatchPreRead - cachedBuf.Len()
			if len(freeSlice) > maxMore {
				freeSlice = freeSlice[:maxMore]
			}
			n, readErr := conn.Read(freeSlice)
			if n > 0 {
				cachedBuf.Truncate(cachedBuf.Len() + n)
			}
			if readErr != nil {
				if E.IsTimeout(readErr) {
					if stopped.Load() {
						return
					}
					continue
				}
				if errors.Is(readErr, io.EOF) && port != 443 && cachedBuf.Len() > 0 {
					return
				}
				clientClosed = true
				cancelDial()
				return
			}
		}
	}()

	finish := func(dialErr error) (net.Conn, bool) {
		stopped.Store(true)
		_ = conn.SetReadDeadline(time.Unix(1, 0))
		<-done
		_ = conn.SetReadDeadline(time.Time{})
		cancelDial()
		if dialErr != nil || clientClosed {
			if cachedBuf != nil {
				cachedBuf.Release()
				cachedBuf = nil
			}
			return conn, clientClosed
		}
		if cachedBuf == nil || cachedBuf.IsEmpty() {
			if cachedBuf != nil {
				cachedBuf.Release()
				cachedBuf = nil
			}
			return conn, false
		}
		return bufio.NewCachedConn(conn, cachedBuf), false
	}

	return dialCtx, finish, nil
}
