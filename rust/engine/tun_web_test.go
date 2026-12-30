package route

import (
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestWebClientBeforeProxyQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := net.Pipe()
		peer.Close()
		if _, _, err := watchHTTPClient(t.Context(), local, 443); err == nil {
			t.Fatal("closed app consumed a proxy connection")
		}
		local.Close()

		local, peer = net.Pipe()
		defer peer.Close()
		defer local.Close()
		go fmt.Fprint(peer, "hello")
		_, finishHello, err := watchHTTPClient(t.Context(), local, 443)
		if err != nil {
			t.Fatal(err)
		}
		stream, isClientClosed := finishHello(nil)
		if isClientClosed {
			t.Fatal("expected open client stream")
		}
		receivedPayload := make([]byte, 5)
		if _, err := io.ReadFull(stream, receivedPayload); err != nil || string(receivedPayload) != "hello" {
			t.Fatal("lost the first bytes", err)
		}

		local, peer = net.Pipe()
		defer peer.Close()
		defer local.Close()
		start := time.Now()
		_, finishFallback, err := watchHTTPClient(t.Context(), local, 443)
		if err != nil || time.Since(start) != 2*time.Second {
			t.Fatal("server-first fallback", err)
		}
		_, isFallbackClosed := finishFallback(nil)
		if isFallbackClosed {
			t.Fatal("expected open server-first stream")
		}
	})
}

func TestWatchHTTPClientCancelsQueuedDialOnClientClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := net.Pipe()
		defer local.Close()

		go func() {
			_, _ = fmt.Fprint(peer, "clienthello")
			time.Sleep(100 * time.Millisecond)
			peer.Close()
		}()

		dialCtx, finish, err := watchHTTPClient(t.Context(), local, 443)
		if err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		<-dialCtx.Done()
		if elapsed := time.Since(start); elapsed != 100*time.Millisecond {
			t.Fatalf("expected dial context cancellation at 100ms, got %v", elapsed)
		}

		_, closed := finish(dialCtx.Err())
		if !closed {
			t.Fatal("expected finish to report clientClosed=true")
		}
	})
}

func TestWatchHTTPClientPreservesBufferedBytesAndClearsDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := net.Pipe()
		defer peer.Close()
		defer local.Close()

		go func() {
			_, _ = fmt.Fprint(peer, "hello")
			time.Sleep(10 * time.Millisecond)
			_, _ = fmt.Fprint(peer, "world")
			time.Sleep(50 * time.Millisecond)
			_, _ = fmt.Fprint(peer, "!")
		}()

		dialCtx, finish, err := watchHTTPClient(t.Context(), local, 443)
		if err != nil {
			t.Fatal(err)
		}

		select {
		case <-dialCtx.Done():
			t.Fatal("dial context canceled while client remained open")
		case <-time.After(30 * time.Millisecond):
		}

		stream, closed := finish(nil)
		if closed {
			t.Fatal("expected clientClosed=false")
		}

		got := make([]byte, len("helloworld!"))
		if _, err := io.ReadFull(stream, got); err != nil || string(got) != "helloworld!" {
			t.Fatalf("expected helloworld!, got %q err=%v", got, err)
		}
	})
}
