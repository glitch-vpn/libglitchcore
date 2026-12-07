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

func TestSessionSocketResetClosesTCPAndUDP(t *testing.T) {
	sockets, err := BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sockets.Close)
	stream := &internet.StreamConfig{}
	if err := sockets.markStream(stream); err != nil {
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
