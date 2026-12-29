//go:build !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"
	"weak"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// namedDatagrams is a session whose apps send datagrams by name: through the
// main server, or through the one that a route calls "other".
type namedDatagrams struct {
	run                   *mihomoRun
	askedMain, askedOther <-chan string
}

func startNamedDatagrams(t *testing.T, mode string, tier routing.Tier, dns dnsconfig.Config) namedDatagrams {
	t.Helper()
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	main, askedMain := namingSocks(t)
	other, askedOther := namingSocks(t)
	link := func(port int) string { return fmt.Sprintf("socks5://127.0.0.1:%d", port) }
	dns.Mode = dnsconfig.ModeFakeIP
	run := newMihomoRun(&engineSession{links: []string{link(main)}, opts: engineOpts{
		geoAssetsDir: mihomoHomeDir, dns: dns,
		routing: routing.Profile{Mode: mode, Tiers: []routing.Tier{tier}, Targets: &routing.Targets{
			Version: routing.TargetsVersion, Servers: []routing.TargetServer{{ID: "other", Link: link(other)}},
		}},
	}})
	t.Cleanup(func() { applyGeoAssetsDir("") })
	run.inbound = mihomoTunnelInbound(&run.session.opts.dns, true)
	if err := run.build(); err != nil {
		t.Fatal(err)
	}
	run.begin(nil)
	t.Cleanup(run.close)
	return namedDatagrams{run, askedMain, askedOther}
}

type datagramOf struct {
	*udpTestPacket
	socket net.Addr
}

func (d datagramOf) LocalAddr() net.Addr { return d.socket }

// send sends a datagram to host from a program's one socket.
func (s namedDatagrams) send(program, host string) {
	flow := udpTestMetadata()
	flow.Host, flow.DstIP, flow.Process = host, netip.Addr{}, program
	flow.SrcPort += uint16(len(program))
	socket := net.UDPAddrFromAddrPort(flow.SourceAddrPort())
	s.run.feed().(*mihomoTunFlows).handler.Tunnel.HandleUDPPacket(datagramOf{newUDPTestPacket(), socket}, flow)
}

// A datagram flow's name is asked for through the server that carries the flow,
// whichever rule chose it, and not in the open.
func TestMihomoFlowNames_GoThroughTheServerOfTheFlow(t *testing.T) {
	skipWhereMihomoRaces(t)
	const program, name = "browser.exe", "site.example"
	for label, c := range map[string]struct {
		mode    string
		tier    routing.Tier
		another bool // carried by the server a route names
		later   bool // the name comes on a socket already carried
	}{
		"a program":            {mode: routing.ModeDirectAll, tier: routing.Tier{Proxy: []string{"process:" + program}}},
		"the same, later on":   {mode: routing.ModeDirectAll, tier: routing.Tier{Proxy: []string{"process:" + program}}, later: true},
		"a keyword":            {mode: routing.ModeDirectAll, tier: routing.Tier{Proxy: []string{"keyword:site"}}},
		"a regular expression": {mode: routing.ModeDirectAll, tier: routing.Tier{Proxy: []string{`regexp:^site\.`}}},
		"the mode":             {mode: routing.ModeProxyAll},
		"a route": {mode: routing.ModeProxyAll, another: true,
			tier: routing.Tier{Routes: []routing.Route{{To: "other", Match: []string{"domain:" + name}}}}},
	} {
		t.Run(label, func(t *testing.T) {
			chosen, beside := recordingResolver(t)
			session := startNamedDatagrams(t, c.mode, c.tier, dnsconfig.Config{Servers: []string{chosen}})
			asked := session.askedMain
			if c.another {
				asked = session.askedOther
			}
			names := []string{name}
			if c.later {
				names = []string{"first.example", name}
			}
			for _, name := range names {
				session.send(program, name)
				requireAsked(t, asked, "udp:"+name)
				requireAsked(t, asked, "udp:"+sitesAddress)
			}
			if len(beside) != 0 {
				t.Errorf("%s was asked for beside the server", <-beside)
			}
		})
	}
}

// Where the chosen DNS server does not answer behind the server, nobody else is
// asked, and the datagram goes nowhere.
func TestMihomoFlowNames_AskNobodyBesideTheChosenServer(t *testing.T) {
	skipWhereMihomoRaces(t)
	const name = "site.example"
	session := startNamedDatagrams(t, routing.ModeProxyAll, routing.Tier{}, dnsconfig.Config{Servers: []string{"192.168.1.1"}})
	session.send("browser.exe", name)
	requireAsked(t, session.askedMain, "udp:"+name)
	for given := time.After(3 * time.Second); ; {
		select {
		case datagram := <-session.askedMain:
			if datagram != "udp:"+name {
				t.Fatalf("the server got %s: another DNS server gave the name an address", datagram)
			}
		case <-given:
			return
		}
	}
}

// besideTheServer hears the names mihomo asks for past the session's servers.
type besideTheServer struct {
	resolver.Resolver
	heard chan string
}

func (b besideTheServer) LookupIP(_ context.Context, name string) ([]netip.Addr, error) {
	b.heard <- name
	return nil, resolver.ErrIPNotFound
}

func (b besideTheServer) LookupIPv4(ctx context.Context, name string) ([]netip.Addr, error) {
	return b.LookupIP(ctx, name)
}

func (b besideTheServer) LookupIPv6(ctx context.Context, name string) ([]netip.Addr, error) {
	return b.LookupIP(ctx, name)
}

// While a config is replaced, mihomo's process-wide resolver is one that asks
// in the open, or there is none and it asks the system's.
func TestMihomoFlowNames_AskNothingOfTheProcessWideResolver(t *testing.T) {
	skipWhereMihomoRaces(t)
	for label, none := range map[string]bool{"one in the open": false, "none": true} {
		t.Run(label, func(t *testing.T) {
			session := startNamedDatagrams(t, routing.ModeProxyAll, routing.Tier{}, dnsconfig.Config{Servers: []string{"9.9.9.9"}})
			general, system := resolver.DefaultResolver, resolver.SystemResolver
			t.Cleanup(func() { resolver.DefaultResolver, resolver.SystemResolver = general, system })
			beside := besideTheServer{system, make(chan string, 64)}
			resolver.DefaultResolver, resolver.SystemResolver = beside, beside
			if none {
				resolver.DefaultResolver = nil
			}
			for _, name := range []string{"first.example", "later.example"} {
				session.send("browser.exe", name)
				select {
				case got := <-beside.heard:
					t.Fatalf("%s was asked for beside the server", got)
				case got := <-session.askedMain:
					if got != "udp:"+name {
						t.Fatalf("the server got %s, want the question for %s", got, name)
					}
				}
				requireAsked(t, session.askedMain, "udp:"+sitesAddress)
			}
			if len(beside.heard) != 0 {
				t.Errorf("%s was asked for beside the server", <-beside.heard)
			}
		})
	}
}

// A lookup under way when the config is replaced ends there.
func TestMihomoFlowNames_AResolverAsksNobodyAfterItsOutbound(t *testing.T) {
	skipWhereMihomoRaces(t)
	session := startNamedDatagrams(t, routing.ModeProxyAll, routing.Tier{}, dnsconfig.Config{Servers: []string{"9.9.9.9"}})
	server := session.run.config.Proxies[session.run.exit[0]].(*adapter.Proxy).ProxyAdapter.(*followedOutbound)
	held := server.resolver()
	if _, err := held.LookupIPv4(t.Context(), "before.example"); err != nil {
		t.Fatal(err)
	}
	requireAsked(t, session.askedMain, "udp:before.example")
	session.run.resetConnections()
	drain(session.askedMain)
	if found, err := held.LookupIPv4(t.Context(), "after.example"); err == nil {
		t.Errorf("found %v", found)
	}
	flow := &C.Metadata{NetWork: C.UDP, Host: "after.example"}
	if err := server.findAddress(t.Context(), flow); !errors.Is(err, errSessionEnded) || flow.Resolved() {
		t.Errorf("the replaced outbound gave %v and the address %s", err, flow.DstIP)
	}
	if len(session.askedMain) != 0 {
		t.Errorf("the server got %s", <-session.askedMain)
	}
}

func TestMihomoFlowNames_KeepTheIPVersionOfADocument(t *testing.T) {
	skipWhereMihomoRaces(t)
	const v4, v6, none = sitesAddress, sitesIPv6Address, "invalid IP"
	for version, want := range map[string]struct{ both, v4Only, v6Only string }{
		"":            {v4, v4, v6},
		"dual":        {v4, v4, v6},
		"ipv4":        {v4, v4, none},
		"ipv6":        {v6, none, v6},
		"ipv4-prefer": {v4, v4, v6},
		"ipv6-prefer": {v6, v4, v6},
		"IPv6":        {v6, none, v6},
		"another":     {v4, v4, v6},
	} {
		t.Run(version, func(t *testing.T) {
			mihomoTestHome(t)
			t.Cleanup(mihomoTeardown)
			t.Cleanup(func() { applyGeoAssetsDir("") })
			at := "127.0.0.1"
			if want.v4Only == none { // the outbound dials its server over IPv6 alone too
				at = "::1"
			}
			port, _ := namingSocksAt(t, net.JoinHostPort(at, "0"))
			link, err := documentlink.Encode(documentlink.Mihomo, "", fmt.Appendf(nil,
				`[{"type":"socks5","server":%q,"port":%d,"ip-version":%q}]`, at, port, version))
			if err != nil {
				t.Fatal(err)
			}
			run := newMihomoRun(&engineSession{links: []string{link}, opts: engineOpts{
				geoAssetsDir: mihomoHomeDir, dns: dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"9.9.9.9"}},
			}})
			run.inbound = mihomoTunnelInbound(&run.session.opts.dns, true)
			if err := run.build(); err != nil {
				t.Fatal(err)
			}
			run.begin(nil)
			defer run.close()
			for name, want := range map[string]string{"site.example": want.both, "v4.example": want.v4Only, "v6.example": want.v6Only} {
				flow := &C.Metadata{NetWork: C.UDP, Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1"), Host: name, DstPort: 443}
				socket, err := run.config.Proxies[run.exit[0]].ListenPacketContext(t.Context(), flow)
				if err == nil {
					_ = socket.Close()
				}
				if flow.DstIP.String() != want {
					t.Errorf("%s is sent to %s (%v), want %s", name, flow.DstIP, err, want)
				}
			}
		})
	}
}

// namingOutbound finds the address of a datagram flow's name itself, as
// mihomo's WireGuard does, before it sends.
type namingOutbound struct {
	C.ProxyAdapter
	finds   netip.Addr
	refuses bool
}

func (o namingOutbound) ListenPacketContext(_ context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if !metadata.Resolved() {
		metadata.DstIP = o.finds
	}
	if o.refuses {
		return nil, errors.New("refused")
	}
	return outbound.NewPacketConn(struct{ net.PacketConn }{}, outbound.NewBase(outbound.BaseOption{Name: o.Name()})), nil
}

// Mihomo tries a refused flow again, maybe through another server, with the same
// metadata, and sends to the address it finds there after.
func TestMihomoFlowNames_ARefusedServerLeavesNoAddress(t *testing.T) {
	run := newMihomoRun(&engineSession{})
	defer run.endLife()
	through := func(finds string, refuses bool) *followedOutbound {
		server := namingOutbound{newPipeOutbound("server", C.WireGuard), netip.MustParseAddr(finds), refuses}
		return &followedOutbound{ProxyAdapter: server, run: run, leaf: mihomoLeafServer}
	}
	flow := &C.Metadata{NetWork: C.UDP, Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1"), Host: "site.example"}
	if _, err := through("203.0.113.1", true).ListenPacketContext(t.Context(), flow); err == nil || flow.Resolved() {
		t.Errorf("the one that refused gave %v and left the address %s", err, flow.DstIP)
	}
	if _, err := through("203.0.113.2", false).ListenPacketContext(t.Context(), flow); err != nil || flow.DstIP.String() != "203.0.113.2" {
		t.Errorf("the next one gave %v and sends to %s, want its own 203.0.113.2", err, flow.DstIP)
	}
}

// Mihomo's encrypted DNS clients have finalizers and reach the session through
// the server they are asked through.
func TestMihomoFlowNames_LeaveNothingInMemoryOnceStopped(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	t.Cleanup(func() { applyGeoAssetsDir("") })
	port, asked := namingSocks(t)
	stopped := func() weak.Pointer[mihomoRun] {
		run := newMihomoRun(&engineSession{links: []string{fmt.Sprintf("socks5://127.0.0.1:%d", port)}, opts: engineOpts{
			geoAssetsDir: mihomoHomeDir, dns: dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"tls://9.9.9.9"}},
		}})
		run.inbound = mihomoTunnelInbound(&run.session.opts.dns, true)
		if err := run.build(); err != nil {
			t.Fatal(err)
		}
		run.begin(nil)
		defer run.close()
		namedDatagrams{run: run}.send("browser.exe", "site.example")
		requireAsked(t, asked, "tcp:9.9.9.9")
		run.resetConnections()
		namedDatagrams{run: run}.send("other.exe", "site.example")
		requireAsked(t, asked, "tcp:9.9.9.9")
		return weak.Make(run)
	}()
	for deadline := time.Now().Add(20 * time.Second); stopped.Value() != nil; runtime.GC() {
		if time.Now().After(deadline) {
			t.Fatal("the session is still held")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// What one server was answered is not taken for the flow of another.
func TestMihomoFlowNames_EachServerAsksForItself(t *testing.T) {
	skipWhereMihomoRaces(t)
	const name = "site.example"
	session := startNamedDatagrams(t, routing.ModeProxyAll,
		routing.Tier{Proxy: []string{"process:browser.exe"}, Routes: []routing.Route{{To: "other", Match: []string{"domain:" + name}}}},
		dnsconfig.Config{Servers: []string{"9.9.9.9"}})
	for program, asked := range map[string]<-chan string{"browser.exe": session.askedMain, "game.exe": session.askedOther} {
		session.send(program, name)
		requireAsked(t, asked, "udp:"+name)
		requireAsked(t, asked, "udp:"+sitesAddress)
	}
}

// Mihomo routes a socket's first datagram alone.
func TestMihomoFlowNames_ABlockedNameLaterOnASocketGoesNowhere(t *testing.T) {
	skipWhereMihomoRaces(t)
	session := startNamedDatagrams(t, routing.ModeProxyAll,
		routing.Tier{Block: []string{"domain:ads.example"}, Proxy: []string{"full:shop.ads.example"}},
		dnsconfig.Config{Servers: []string{"9.9.9.9"}, Hosts: map[string][]string{"nas.example": {"203.0.113.5"}}})
	for _, name := range []string{"site.example", "ads.example", "shop.ads.example", "nas.example"} {
		session.send("browser.exe", name)
	}
	var asked []string
	for datagram := ""; datagram != "udp:203.0.113.5"; {
		datagram = requireNextAsked(t, session.askedMain)
		asked = append(asked, datagram)
	}
	count := func(what string) (n int) {
		for _, one := range asked {
			if one == what {
				n++
			}
		}
		return n
	}
	if count("udp:ads.example") != 0 || count("udp:nas.example") != 0 || count("udp:shop.ads.example") == 0 || count("udp:"+sitesAddress) != 2 {
		t.Errorf("the server got %v; want site and shop asked for and sent to, and nothing of the other two but nas's own address", asked)
	}
}

// Only a server that is asked through the outbound given to it is taken.
func TestMihomoFlowNames_TakesServersThatGoThroughTheCarrier(t *testing.T) {
	for name, c := range map[string]struct{ chosen, servers []string }{
		"none":                    {nil, []string{"1.1.1.1:53"}},
		"every transport":         {[]string{"9.9.9.9", "tcp://9.9.9.9", "tls://9.9.9.9", "https://9.9.9.9/dns-query", "quic://9.9.9.9"}, []string{"9.9.9.9:53", "9.9.9.9:53", "9.9.9.9:853", "https://9.9.9.9:443/dns-query", "9.9.9.9:853"}},
		"the device's beside one": {[]string{"system://", "9.9.9.9"}, []string{"9.9.9.9:53"}},
		"the device's alone":      {[]string{"system://", "dhcp://eth0", "ts://net", "et://net"}, []string{"1.1.1.1:53"}},
		"the home's alone":        {[]string{"192.168.1.1", "https://[fd00::1]/dns-query", "100.100.100.100"}, []string{"192.168.1.1:53", "https://[fd00::1]:443/dns-query", "100.100.100.100:53"}},
		"the home's beside one":   {[]string{"192.168.1.1", "9.9.9.9"}, []string{"192.168.1.1:53", "9.9.9.9:53"}},
		"by a name":               {[]string{"https://dns.example/dns-query"}, []string{"https://dns.example:443/dns-query"}},
	} {
		t.Run(name, func(t *testing.T) {
			var servers []string
			for _, server := range carriedServers(mihomoconfig.Inbound{DNS: dnsconfig.Config{Servers: c.chosen}}) {
				servers = append(servers, server.Addr)
			}
			if !slices.Equal(servers, c.servers) {
				t.Errorf("asks %v, want %v", servers, c.servers)
			}
		})
	}
}
