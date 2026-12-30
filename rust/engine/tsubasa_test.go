package tsubasa

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

func TestTsubasa(t *testing.T) {
	wire, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	options := Options{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(wire.LocalAddr().(*net.UDPAddr).Port)},
		Password:      "local relay test password", ConnectTimeout: badoption.Duration(5 * time.Second),
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	cfg := relay.Config{
		PSK: crypto.DerivePSK(options.Password), MaxWire: 1452, Streams: true,
		FEC: relay.FECConfig{Enabled: true, HARQ: true},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != "echo.test:443" {
				return nil, errors.New("unexpected destination")
			}
			return (&net.Dialer{}).DialContext(ctx, network, target.Addr().String())
		},
	}
	server := relay.NewServer(wire, wire.LocalAddr().(*net.UDPAddr), cfg)
	go server.Run(ctx)
	scope := adapter.NewScope(ctx, nil)
	defer scope.Close()
	o, err := NewOutbound(ctx, nil, nil, "proxy", options)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.(adapter.Lifecycle).Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	destination := M.ParseSocksaddr("echo.test:443")
	if _, err := o.DialContext(ctx, "udp", destination); err == nil {
		t.Fatal("accepted UDP")
	}
	for _, size := range []int{0, 1 << 20} {
		payload := bytes.Repeat([]byte("abcdefgh"), size/8)
		go func() {
			c, err := target.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.CopyN(c, c, 4); err == nil {
				c.Write(payload)
			}
		}()
		c, err := o.DialContext(ctx, "tcp", destination)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, "ping"); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 4+size)
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatal(err)
		}
		if string(got[:4]) != "ping" || !bytes.Equal(got[4:], payload) {
			t.Fatal("stream data mismatch")
		}
		c.Close()
	}
}

func TestHandshakeFailures(t *testing.T) {
	wire, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	scope := adapter.NewScope(t.Context(), nil)
	defer scope.Close()
	options := Options{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(wire.LocalAddr().(*net.UDPAddr).Port)},
		Password:      "test timeout password", ConnectTimeout: badoption.Duration(50 * time.Millisecond),
	}
	check := func(want error) {
		t.Helper()
		o, err := NewOutbound(t.Context(), nil, nil, "proxy", options)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.(adapter.Lifecycle).Start(adapter.StartStateStart, scope); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	check(context.DeadlineExceeded)
	cfg := relay.Config{PSK: crypto.DerivePSK(options.Password), MaxWire: 1452}
	server := relay.NewServer(wire, wire.LocalAddr().(*net.UDPAddr), cfg)
	go server.Run(scope.Context())
	options.ConnectTimeout = badoption.Duration(5 * time.Second)
	check(relay.ErrNoStreams)
}
