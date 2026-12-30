package tsubasa

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Options struct {
	option.ServerOptions
	Password       string             `json:"password"`
	ConnectTimeout badoption.Duration `json:"connect_timeout"`
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register(registry, "tsubasa", NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	server   *net.UDPAddr
	password string
	timeout  time.Duration
	client   *relay.Client
}

func NewOutbound(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	ip, err := netip.ParseAddr(options.Server)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || options.ServerPort == 0 {
		return nil, errors.New("tsubasa requires an IPv4 server and port")
	}
	if options.Password == "" || options.ConnectTimeout <= 0 {
		return nil, errors.New("tsubasa requires a password and positive connect_timeout")
	}
	return &Outbound{
		Adapter:  outbound.NewAdapter("tsubasa", tag, []string{N.NetworkTCP}, nil),
		server:   net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, options.ServerPort)),
		password: options.Password,
		timeout:  time.Duration(options.ConnectTimeout),
	}, nil
}

type streamsOnly struct{ done <-chan struct{} }

func (s streamsOnly) ReadPacket() ([]byte, error) {
	<-s.done
	return nil, net.ErrClosed
}

func (streamsOnly) WritePacket([]byte) error { return nil }
func (streamsOnly) Close() error             { return nil }

func (o *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	cfg := relay.Config{
		PSK:       crypto.DerivePSK(o.password),
		MaxWire:   1452,
		Transport: "udp",
		Streams:   true,
		FEC:       relay.FECConfig{Enabled: true, HARQ: true},
	}
	o.password = ""
	ctx, cancel := context.WithCancel(scope.Context())
	client := relay.NewPacketClient(streamsOnly{ctx.Done()}, []*net.UDPAddr{o.server}, cfg, 15*time.Second)
	timer := time.AfterFunc(o.timeout, cancel)
	err := client.Start(ctx)
	if !timer.Stop() {
		err = context.DeadlineExceeded
	}
	if err == nil && !client.StreamsAvailable() {
		err = relay.ErrNoStreams
	}
	if err != nil {
		cancel()
		client.Wait()
		return err
	}
	scope.Add(func() error {
		cancel()
		client.Wait()
		return nil
	})
	o.client = client
	return nil
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if N.NetworkName(network) != N.NetworkTCP || !destination.IsValid() || destination.Port == 0 {
		return nil, os.ErrInvalid
	}
	if o.client == nil {
		return nil, net.ErrClosed
	}
	return o.client.OpenStream(destination.String())
}

func (*Outbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}
