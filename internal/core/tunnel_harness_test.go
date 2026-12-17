//go:build with_gvisor && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/link/pipe"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/icmp"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/tcp"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/udp"
	tun "github.com/metacubex/sing-tun"
)

// The app's address on the TUN, and a public address it dials: the TUN stack
// bounces anything that is not global unicast back to the app, so a flow that
// is to reach a loopback server goes to this address and the direct outbound
// redirects it.
var (
	tunTestApp  = netip.MustParseAddr("10.10.0.2")
	tunTestDest = netip.MustParseAddr("203.0.113.10")
)

const tunTestMTU = 1420

// pipeTun is a TUN device whose far end is a link endpoint the test drives.
type pipeTun struct{ ep *pipe.Endpoint }

func (t *pipeTun) Read([]byte) (int, error)    { return 0, io.EOF }
func (t *pipeTun) Write(b []byte) (int, error) { return len(b), nil }
func (t *pipeTun) Close() error                { return nil }

func (t *pipeTun) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt.Clone())
	n, err := t.ep.WritePackets(pkts)
	pkts.DecRef()
	if err != nil {
		return 0, errors.New(err.String())
	}
	return n, nil
}

func (t *pipeTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return t.ep, stack.NICOptions{}, nil
}

// channelTun is a TUN device on a channel endpoint, for a test that reads the
// stack's replies packet by packet.
type channelTun struct{ ep *channel.Endpoint }

func (t channelTun) Read([]byte) (int, error)                     { return 0, io.EOF }
func (t channelTun) Write(b []byte) (int, error)                  { return len(b), nil }
func (t channelTun) Close() error                                 { return nil }
func (t channelTun) WritePacket(*stack.PacketBuffer) (int, error) { return 0, nil }
func (t channelTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return t.ep, stack.NICOptions{}, nil
}

// replaceTunDevice has every tunnel opened in the test stand on what open gives.
func replaceTunDevice(t *testing.T, open func(tun.Options) (tun.Tun, error)) {
	t.Helper()
	real := newTunDevice
	newTunDevice = open
	t.Cleanup(func() { newTunDevice = real })
}

// startTestTunnel runs the tunnel's own stack over device, with its flows going
// to session.
func startTestTunnel(t *testing.T, device tun.Tun, mtu uint32, session sessionFlows) *tunnel {
	t.Helper()
	tunnel := &tunnel{device: device, releaseAdapter: func() {}}
	tunnel.flows.use(session)
	if err := tunnel.startStack(tun.Options{Name: desktopAdapterName, MTU: mtu, Inet4Address: []netip.Prefix{tunnelPrefix4}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tunnel.close)
	return tunnel
}

// tunApps is the app side of the TUN: a gVisor stack whose every packet
// crosses the pipe into the core's stack.
func tunApps(t *testing.T, appSide *pipe.Endpoint) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	if err := s.CreateNIC(1, appSide); err != nil {
		t.Fatalf("app NIC: %v", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(tunTestApp.As4()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("app address: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	t.Cleanup(s.Close)
	return s
}

func dialTunTCP(t *testing.T, apps *stack.Stack, dst netip.AddrPort) (net.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, apps, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dst.Addr().As4()), Port: dst.Port()}, ipv4.ProtocolNumber)
}

func dialTunUDP(t *testing.T, apps *stack.Stack, dst netip.AddrPort) *gonet.UDPConn {
	t.Helper()
	conn, err := gonet.DialUDP(apps, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dst.Addr().As4()), Port: dst.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial udp %s: %v", dst, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}
