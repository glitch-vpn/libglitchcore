//go:build with_gvisor && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip/link/pipe"
	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
)

// namedSession answers every line and datagram with its own name.
type namedSession struct {
	name    string
	sockets sync.Map
}

func (s *namedSession) NewConnection(_ context.Context, conn net.Conn, _ metadata.Metadata) error {
	defer conn.Close()
	for lines := bufio.NewScanner(conn); lines.Scan(); {
		if _, err := conn.Write([]byte(s.name + "\n")); err != nil {
			return err
		}
	}
	return nil
}

func (s *namedSession) NewPacket(_ context.Context, key netip.AddrPort, datagram *buf.Buffer, flow metadata.Metadata, replies func(network.PacketConn) network.PacketWriter) {
	s.sockets.Store(key, true)
	datagram.Release()
	_ = replies(nil).WritePacket(buf.As([]byte(s.name)), flow.Destination)
}

func (s *namedSession) takeDatagram(key netip.AddrPort, datagram *buf.Buffer, flow metadata.Metadata, replies func(network.PacketConn) network.PacketWriter) bool {
	if _, ok := s.sockets.Load(key); !ok {
		return false
	}
	s.NewPacket(context.Background(), key, datagram, flow, replies)
	return true
}

// A tunnel pointed at another session gives it the flows that open from then
// on; one that is open stays with the session that took it until that session
// is forgotten.
func TestTunnel_PointedAtAnotherSessionKeepsItsOpenConnections(t *testing.T) {
	coreSide, appSide := pipe.New("", "", tunTestMTU)
	first := &namedSession{name: "first"}
	tunnel := startTestTunnel(t, &pipeTun{ep: coreSide}, tunTestMTU, first)
	apps := tunApps(t, appSide)
	dst := netip.AddrPortFrom(tunTestDest, 443)
	connect := func() net.Conn {
		conn, err := dialTunTCP(t, apps, dst)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	ask := func(conn net.Conn) string {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("who\n")); err != nil {
			t.Fatal(err)
		}
		answer := make([]byte, 16)
		n, err := conn.Read(answer)
		if err != nil {
			t.Fatal(err)
		}
		return string(answer[:n])
	}

	kept, datagrams := connect(), dialTunUDP(t, apps, dst)
	if tcp, udp := ask(kept), ask(datagrams); tcp != "first\n" || udp != "first" {
		t.Fatalf("before: %q and %q, want the first session", tcp, udp)
	}
	tunnel.flows.use(&namedSession{name: "second"})
	if answer := ask(kept); answer != "first\n" {
		t.Errorf("the open connection went to %q", answer)
	}
	if answer := ask(connect()); answer != "second\n" {
		t.Errorf("a new connection went to %q", answer)
	}
	if answer := ask(dialTunUDP(t, apps, dst)); answer != "second" {
		t.Errorf("a new socket's datagram went to %q", answer)
	}
	if answer := ask(datagrams); answer != "first" {
		t.Errorf("the open socket's datagram went to %q", answer)
	}
	tunnel.flows.forget(first)
	if answer := ask(datagrams); answer != "second" {
		t.Errorf("with the first session gone its socket's datagram went to %q", answer)
	}
}
