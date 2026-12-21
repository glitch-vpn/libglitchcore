//go:build !no_xray

package xraydialer

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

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
