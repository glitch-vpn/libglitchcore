//go:build !no_xray

package xraydialer

import (
	"context"
	"encoding/binary"
	"net"
	"syscall"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
)

// The interface a route names reaches the socket itself: a datagram socket
// carries its index, and a TCP one bound to the machine's network no longer
// reaches a loopback server.
func TestARoutesInterfaceIsSetOnTheSocket(t *testing.T) {
	probe, err := net.Dial("udp4", "203.0.113.7:9") // sends nothing
	if err != nil {
		t.Skipf("no default route on this machine: %v", err)
	}
	own := probe.LocalAddr().(*net.UDPAddr).IP
	_ = probe.Close()
	nic := interfaceHolding(t, own)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	boundTo := ""
	sockets, err := BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{}, func(_ context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
		return server, boundTo, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sockets.Close)
	stream := &internet.StreamConfig{}
	if err := sockets.markStream(stream); err != nil {
		t.Fatal(err)
	}
	dial := func(network string, address net.Addr) (net.Conn, error) {
		dst, err := xrayNet.ParseDestination(network + ":" + address.String())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dst, stream.SocketSettings)
		if err == nil {
			t.Cleanup(func() { _ = conn.Close() })
		}
		return conn, err
	}

	if _, err := dial("tcp", listener.Addr()); err != nil {
		t.Fatalf("unbound: %v", err)
	}
	boundTo = nic.Name
	if _, err := dial("tcp", listener.Addr()); err == nil {
		t.Errorf("a TCP socket bound to %q reached a loopback server", nic.Name)
	}
	conn, err := dial("udp", &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := conn.(*xrayNet.PacketConnWrapper).PacketConn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var index [4]byte
	var optErr error
	_ = raw.Control(func(fd uintptr) {
		size := int32(len(index))
		optErr = windows.Getsockopt(windows.Handle(fd), syscall.IPPROTO_IP, internet.IP_UNICAST_IF, &index[0], &size)
	})
	if optErr != nil || (binary.BigEndian.Uint32(index[:]) != uint32(nic.Index) && binary.LittleEndian.Uint32(index[:]) != uint32(nic.Index)) {
		t.Errorf("the UDP socket is bound to interface %v, %v, want %d", index, optErr, nic.Index)
	}
}

func interfaceHolding(t *testing.T, ip net.IP) net.Interface {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, nic := range interfaces {
		addresses, _ := nic.Addrs()
		for _, address := range addresses {
			if prefix, ok := address.(*net.IPNet); ok && prefix.IP.Equal(ip) {
				return nic
			}
		}
	}
	t.Skipf("no interface holds %s", ip)
	return net.Interface{}
}
