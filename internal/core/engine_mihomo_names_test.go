//go:build !no_mihomo

package core

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

type mihomoNameSession struct {
	run       *mihomoRun
	proxyMode bool
	port      atomic.Uint32
}

// loopbackDirect stands in for the sockets of DIRECT: each is written down
// with the address it is for, a name's looked up as DIRECT does, and reaches a
// listener on loopback.
type loopbackDirect struct {
	*outbound.Direct
	net  *nameNet
	sink net.Addr
}

func (d loopbackDirect) DialContext(ctx context.Context, flow *C.Metadata) (C.Conn, error) {
	address := flow.DstIP
	if flow.Host != "" {
		found, err := resolver.LookupIPv4WithResolver(ctx, flow.Host, resolver.DirectHostResolver)
		if err != nil {
			return nil, err
		}
		address = found[0]
	}
	d.net.note("direct to " + netip.AddrPortFrom(address, flow.DstPort).String())
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", d.sink.String())
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, d), nil
}

func startMihomoNameSession(t *testing.T, n *nameNet, prof routing.Profile, dns dnsconfig.Config, proxyMode bool) nameSession {
	t.Helper()
	skipWhereMihomoRaces(t)
	s := newTestSession()
	s.links, s.opts = n.exits, engineOpts{routing: prof, dns: dns, sniffing: true, geoAssetsDir: mihomoSessionHome(t)}
	run := newMihomoRun(s)
	if proxyMode {
		run.inbound = mihomoconfig.Inbound{MixedPort: 1, DNS: dns}
	} else {
		run.inbound = mihomoTunnelInbound(&s.opts.dns, true)
	}
	if err := run.build(); err != nil {
		t.Fatal(err)
	}
	detachProxyInbound(run.config)
	run.config.General.FindProcessMode = process.FindProcessOff
	direct := run.config.Proxies["DIRECT"].(*adapter.Proxy).ProxyAdapter.(*followedOutbound)
	direct.ProxyAdapter = loopbackDirect{direct.ProxyAdapter.(*outbound.Direct), n, tcpSink(t)}
	run.begin(nil)
	t.Cleanup(run.close)
	started := &mihomoNameSession{run: run, proxyMode: proxyMode}
	started.port.Store(40000)
	return started
}

func (s *mihomoNameSession) flow(t *testing.T, network C.NetWork, site string, port uint16) *C.Metadata {
	flow := &C.Metadata{NetWork: network, Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1"), SrcPort: uint16(s.port.Add(1)), DstPort: port}
	if s.proxyMode {
		// As mihomo's SOCKS listener hands over a CONNECT to a name.
		flow.Type, flow.InName, flow.Host = C.SOCKS5, mihomoconfig.ProxyInName, site
		return flow
	}
	flow.DstIP, _ = netip.AddrFromSlice(fakeIPFor(t, site).To4())
	return flow
}

func (s *mihomoNameSession) open(t *testing.T, site string) net.Conn {
	t.Helper()
	app, engine := net.Pipe()
	go mihomoTunnel.Tunnel.HandleTCPConn(engine, s.flow(t, C.TCP, site, 443))
	return app
}

func TestMihomo_NamesMeetAddressRules(t *testing.T) {
	testNamesMeetAddressRules(t, startMihomoNameSession)
}

func (d loopbackDirect) ListenPacketContext(_ context.Context, flow *C.Metadata) (C.PacketConn, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	d.net.note("direct to " + flow.AddrPort().String())
	return outbound.NewPacketConn(&echoingPackets{PacketConn: pc, net: d.net}, d), nil
}

func (d loopbackDirect) ResolveUDP(ctx context.Context, flow *C.Metadata) error {
	found, err := resolver.LookupIPv4WithResolver(ctx, flow.Host, resolver.DirectHostResolver)
	if err == nil {
		flow.DstIP = found[0]
	}
	return err
}

// echoingPackets answers each datagram from where it was sent.
type echoingPackets struct {
	net.PacketConn
	net *nameNet
	to  atomic.Pointer[net.UDPAddr]
}

func (p *echoingPackets) WriteTo(b []byte, to net.Addr) (int, error) {
	p.net.note("direct to " + to.String())
	p.to.Store(to.(*net.UDPAddr))
	return p.PacketConn.WriteTo(b, p.LocalAddr())
}

func (p *echoingPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := p.PacketConn.ReadFrom(b)
	return n, p.to.Load(), err
}

// appDatagram is one an app's socket sends; answers name where each reply to
// the socket reads as coming from.
type appDatagram struct {
	source  net.Addr
	answers chan string
}

func (appDatagram) Data() []byte          { return []byte("datagram") }
func (d appDatagram) LocalAddr() net.Addr { return d.source }
func (appDatagram) Drop()                 {}
func (d appDatagram) WriteBack(b []byte, from net.Addr) (int, error) {
	d.answers <- from.String()
	return len(b), nil
}

// A socket's datagrams go to the address their site's rule read, answered from
// the address the app sent to. mihomo keeps a socket on one outbound, so once
// it sends to another site too it leaves as with no rule by address: nothing of
// the second site goes direct, and no direct resolver hears its name. A socket
// that is no browser's QUIC meets no rule by address at all.
func TestMihomo_NamedDatagramsGoDirectForOneSiteAlone(t *testing.T) {
	n := newNameNet(t)
	s := startMihomoNameSession(t, n, countryDirect(routing.ModeProxyAll), n.dns(dnsconfig.ModeFakeIP), false).(*mihomoNameSession)
	door := mihomoDoor{Tunnel: mihomoTunnel.Tunnel, run: s.run}
	first := s.flow(t, C.UDP, "home.test", quicPort)
	answers := make(chan string, 64)
	send := func(flow *C.Metadata) {
		door.HandleUDPPacket(appDatagram{net.UDPAddrFromAddrPort(flow.SourceAddrPort()), answers}, flow)
	}
	answered := func(flow *C.Metadata) {
		t.Helper()
		for tries := 0; ; tries++ {
			select {
			case from := <-answers:
				if from == flow.AddrPort().String() {
					return
				}
			case <-time.After(500 * time.Millisecond):
				if tries == 10 {
					t.Fatalf("no answer from %s; left: %q", flow.AddrPort(), n.left(0))
				}
				send(flow.Clone())
			}
		}
	}

	for range 2 {
		send(first.Clone())
		answered(first)
	}
	if got, want := n.left(2), []string{"direct to 193.0.0.7:443", "exit asks home.test"}; !slices.Equal(got, want) {
		t.Fatalf("one site: %q, want %q", got, want)
	}

	n.forget()
	for _, site := range []string{"abroad.test", "home.test", "another.test"} {
		flow := first.Clone()
		flow.DstIP = s.flow(t, C.UDP, site, quicPort).DstIP
		send(flow.Clone())
		answered(flow)
	}
	for _, left := range n.left(0) {
		if strings.HasPrefix(left, "direct") {
			t.Errorf("several sites from the socket: %q", left)
		}
	}

	// Another socket of the app is none the worse.
	n.forget()
	other := s.flow(t, C.UDP, "home.test", quicPort)
	send(other.Clone())
	answered(other)
	if got := n.left(1); !slices.Contains(got, "direct to 193.0.0.7:443") {
		t.Errorf("another socket: %q", got)
	}

	n.forget()
	call := s.flow(t, C.UDP, "home.test", 7000)
	send(call.Clone())
	answered(call)
	if got, want := n.left(2), []string{"exit asks home.test", "exit to 193.0.0.7:7000"}; !slices.Equal(got, want) {
		t.Errorf("a call: %q, want %q", got, want)
	}
}

// A lookup nobody answers holds up neither a reset nor the session's end, and
// after a reset names are looked up on the new config.
func TestMihomo_ResetAndEndDuringALookup(t *testing.T) {
	for _, proxyMode := range []bool{false, true} {
		for what, act := range map[string]func(*mihomoRun){"reset": (*mihomoRun).resetConnections, "end": (*mihomoRun).close} {
			t.Run(what+map[bool]string{false: " of a tunnel", true: " of a proxy"}[proxyMode], func(t *testing.T) {
				n := newNameNet(t)
				n.silent.Store(true)
				s := startMihomoNameSession(t, n, countryDirect(routing.ModeProxyAll), n.dns(dnsconfig.ModeFakeIP), proxyMode).(*mihomoNameSession)
				conn := s.open(t, "home.test")
				defer conn.Close()
				if got := n.left(1); !slices.Equal(got, []string{"exit asks home.test"}) {
					t.Fatalf("%q, want the lookup alone", got)
				}
				began := time.Now()
				act(s.run)
				if took := time.Since(began); took > 2*time.Second {
					t.Fatalf("took %s", took)
				}
				if what == "end" {
					return
				}
				n.silent.Store(false)
				n.forget()
				again := s.open(t, "abroad.test")
				defer again.Close()
				// The flow that waited goes on through the exit as well.
				if got := n.left(3); !slices.Contains(got, "exit asks abroad.test") || !slices.Contains(got, "exit to abroad.test:443") {
					t.Fatalf("after the reset: %q", got)
				}
			})
		}
	}
}
