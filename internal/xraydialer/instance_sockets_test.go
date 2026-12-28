//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/xtls/xray-core/app/proxyman"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	xrayHTTP "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/header/custom"
)

type relayHandler struct {
	outbound.Handler
	client proxy.Outbound
}

func (r relayHandler) GetOutbound() proxy.Outbound { return r.client }

func TestInstanceSocketRelayResolution(t *testing.T) {
	if dialContent(relayHandler{client: &wireguard.Handler{}}).SkipDNSResolve {
		t.Fatal("WireGuard would use its own remote resolver")
	}
	if !dialContent(relayHandler{}).SkipDNSResolve {
		t.Fatal("the relay should receive the destination name")
	}
}

func TestProbeHTTPChainDoesNotShareTheDestinationCache(t *testing.T) {
	server := xrayNet.ParseAddress("127.0.0.1")
	proxy := &xrayHTTP.ClientConfig{Server: &protocol.ServerEndpoint{Address: xrayNet.NewIPOrDomain(server), Port: 443}}
	stream := &internet.StreamConfig{SocketSettings: &internet.SocketConfig{DialerProxy: "relay"}}
	ob := &xrayCore.OutboundHandlerConfig{ProxySettings: serial.ToTypedMessage(proxy), SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream})}
	sockets, err := bindProbeSockets(&xrayCore.Config{Outbound: []*xrayCore.OutboundHandlerConfig{ob}}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sockets.Close()
	msg, err := ob.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if msg.(*xrayHTTP.ClientConfig).Server.Address.AsAddress().String() == server.String() {
		t.Fatal("chain shares the global HTTP/2 cache with a direct dial")
	}
}

func TestInstanceSocketResetClosesTCPAndUDP(t *testing.T) {
	sockets, err := BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sockets.Close)
	stream := &internet.StreamConfig{}
	if err := sockets.markStream(stream, instanceSocketDial{sockets: sockets}); err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })

	dial := func(addr net.Addr) net.Conn {
		t.Helper()
		dest, err := xrayNet.ParseDestination(addr.Network() + ":" + addr.String())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, stream.SocketSettings)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	oldTCP, oldUDP := dial(tcp.Addr()), dial(udp.LocalAddr())
	sockets.Reset()
	for _, conn := range []net.Conn{oldTCP, oldUDP} {
		if err := conn.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Errorf("old %s socket remains open: %v", conn.LocalAddr().Network(), err)
		}
	}
	freshTCP, freshUDP := dial(tcp.Addr()), dial(udp.LocalAddr())
	for _, conn := range []net.Conn{freshTCP, freshUDP} {
		if err := conn.SetDeadline(time.Now()); err != nil {
			t.Errorf("fresh %s socket is unusable: %v", conn.LocalAddr().Network(), err)
		}
	}
}

// A dial under a retired tag, as a transport's detached retry makes after the
// instance closed, is refused before it reaches the network.
func TestRetiredTagRefusesADial(t *testing.T) {
	sockets, err := BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	stream := &internet.StreamConfig{}
	if err := sockets.markStream(stream, instanceSocketDial{sockets: sockets}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan struct{}, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- struct{}{}
			_ = conn.Close()
		}
	}()
	dest, err := xrayNet.ParseDestination("tcp:" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	sockets.Close()
	conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, stream.SocketSettings)
	if conn != nil {
		_ = conn.Close()
	}
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial under a retired tag = %v, want net.ErrClosed", err)
	}
	select {
	case <-accepted:
		t.Fatal("a dial under a retired tag reached the network")
	case <-time.After(200 * time.Millisecond):
	}
}

// A probe that closes retires its own tags only: the sockets of a session
// running beside it stay open.
func TestProbeCloseLeavesASessionsSocketsOpen(t *testing.T) {
	sockets, err := BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sockets.Close)
	stream := &internet.StreamConfig{}
	if err := sockets.markStream(stream, instanceSocketDial{sockets: sockets}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	dest, err := xrayNet.ParseDestination("tcp:" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, stream.SocketSettings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	for range 5 {
		inst, _ := startedInstance(t, grpcLinkFormat)
		closeProbe := dialInBackground(t, inst)
		time.Sleep(50 * time.Millisecond)
		if err := closeProbe(); err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("the session's socket closed with the probes: %v", err)
	}
	if again, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, stream.SocketSettings); err != nil {
		t.Fatalf("the session can no longer dial: %v", err)
	} else {
		_ = again.Close()
	}
}

// A custom header tells QUIC the whole length of what it read, so a datagram
// QUIC has no room for must not reach it.
func TestAnswerPastQUICsBufferIsDropped(t *testing.T) {
	t.Run("session", func(t *testing.T) { checkAnswerSize(t, false) })
	t.Run("managed", func(t *testing.T) { checkAnswerSize(t, true) })
}

func checkAnswerSize(t *testing.T, managed bool) {
	sockets, err := BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sockets.Close)
	header := &custom.UDPConfig{Client: []*custom.UDPItem{{Rand: 4}}, Server: []*custom.UDPItem{{Packet: []byte("ok")}}}
	stream := &internet.StreamConfig{ProtocolName: "splithttp", Udpmasks: []*serial.TypedMessage{serial.ToTypedMessage(header)}}
	if managed {
		marker, release := registerManagedSocket(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}, socketPolicy{})
		t.Cleanup(release)
		stream.SocketSettings = &internet.SocketConfig{Interface: marker}
	}
	if err := sockets.markStream(stream, instanceSocketDial{sockets: sockets}); err != nil {
		t.Fatal(err)
	}
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	dest, err := xrayNet.ParseDestination("udp:" + server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, stream.SocketSettings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	masked, err := header.WrapPacketConnClient(conn.(*xrayNet.PacketConnWrapper).PacketConn, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := masked.WriteTo([]byte("hello"), server.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4096)
	_, client, err := server.ReadFrom(buffer)
	if err != nil {
		t.Fatal(err)
	}
	const quicBuffer = 1452
	for _, size := range []int{quicBuffer + 1, 3000, quicBuffer} {
		if _, err := server.WriteTo(append([]byte("ok"), make([]byte, size)...), client); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := masked.ReadFrom(buffer[:quicBuffer]); n != quicBuffer || err != nil {
		t.Errorf("read %d bytes, %v; want the one packet that fits", n, err)
	}
}
