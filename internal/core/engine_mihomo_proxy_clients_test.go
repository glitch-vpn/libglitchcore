//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	mihomoAdapterInbound "github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	mihomoInbound "github.com/metacubex/mihomo/listener/inbound"

	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
)

func listenForClients(t *testing.T, clients *proxyClients) net.Listener {
	t.Helper()
	config := &proxyListenConfig{inner: &net.ListenConfig{}, clients: clients}
	listener, err := config.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func acceptOne(t *testing.T, listener net.Listener) (server, client net.Conn) {
	t.Helper()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err = listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

func readEnds(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection of the closed session delivered data")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("a connection of the closed session is still open")
	}
}

func TestProxyClients_CloseAllEndsTheAcceptedConnectionsAndRefusesLaterOnes(t *testing.T) {
	clients := newProxyClients()
	listener := listenForClients(t, clients)
	first, firstPeer := acceptOne(t, listener)
	second, _ := acceptOne(t, listener)
	if _, ok := first.(*proxyClientTCPConn); !ok {
		t.Fatalf("an accepted connection is a %T, which hides the TCP connection's own methods", first)
	}
	_ = second.Close()
	if len(clients.conns) != 1 {
		t.Fatalf("a closed connection stays held: %d held", len(clients.conns))
	}

	clients.closeAll()
	readEnds(t, firstPeer)

	late, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	go func() { _, _ = listener.Accept() }()
	readEnds(t, late)
}

type countingTunnel struct {
	C.Tunnel
	connections, packets int
}

func (c *countingTunnel) HandleTCPConn(net.Conn, *C.Metadata)      { c.connections++ }
func (c *countingTunnel) HandleUDPPacket(C.UDPPacket, *C.Metadata) { c.packets++ }

type droppedPacket struct {
	C.UDPPacket
	dropped bool
}

func (p *droppedPacket) Drop() { p.dropped = true }

func TestProxyTunnel_HandsNothingToMihomoOnceTheSessionIsClosed(t *testing.T) {
	clients := newProxyClients()
	inner := &countingTunnel{}
	tunnel := proxyTunnel{Tunnel: inner, clients: clients}
	left, right := net.Pipe()
	defer right.Close()

	tunnel.HandleTCPConn(left, nil)
	tunnel.HandleUDPPacket(&droppedPacket{}, nil)
	if inner.connections != 1 || inner.packets != 1 {
		t.Fatalf("a running session's traffic did not reach the tunnel: %d connections, %d packets", inner.connections, inner.packets)
	}

	clients.closeAll()
	packet := &droppedPacket{}
	tunnel.HandleTCPConn(left, nil)
	tunnel.HandleUDPPacket(packet, nil)
	if inner.connections != 1 || inner.packets != 1 || !packet.dropped {
		t.Fatalf("an ended session's traffic reached the tunnel: %d connections, %d packets, dropped %t", inner.connections, inner.packets, packet.dropped)
	}
	readEnds(t, right)
}

// Without a login the listener takes TCP clients before it binds the UDP port. A
// client of a start that then fails is let go with the listener.
func TestListenProxyInbound_FailedUDPBindClosesTheClients(t *testing.T) {
	control, allowed := mihomoProxyListenControl, mihomoAdapterInbound.AllowedIPs()
	t.Cleanup(func() {
		mihomoProxyListenControl = control
		mihomoAdapterInbound.SetAllowedIPs(allowed)
	})
	mihomoAdapterInbound.SetAllowedIPs([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	var client net.Conn
	mihomoProxyListenControl = func(network, address string, _ syscall.RawConn) error {
		if !strings.HasPrefix(network, "udp") {
			return nil
		}
		var err error
		if client, err = net.Dial("tcp", address); err != nil {
			t.Error(err)
			return err
		}
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = client.Write([]byte{5, 1, 0})
		// The answer says that the listener has accepted the client.
		if _, err := io.ReadFull(client, make([]byte, 2)); err != nil {
			t.Error(err)
		}
		return errors.New("the UDP port is refused")
	}
	port, err := loopbackport.Pick()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := mihomoInbound.NewMixed(&mihomoInbound.MixedOption{
		BaseOption: mihomoInbound.BaseOption{Listen: "127.0.0.1", Port: strconv.Itoa(port)}, UDP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := listenProxyInbound(listener, port); err == nil {
		closeProxyInbound()
		t.Fatal("the listener came up without its UDP port")
	}
	if client == nil {
		t.Fatal("no client came before the UDP bind")
	}
	defer client.Close()
	readEnds(t, client)
}
