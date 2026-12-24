//go:build !no_xray

package core

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	D "github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"
	xproxy "golang.org/x/net/proxy"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

type xrayNameSession struct {
	run   *xrayRun
	entry xrayEntry // nil in proxy mode
	names xrayEntry // where a site's fake address is asked for
	proxy string
}

// startXrayNameSession is a session as the core starts it, but for the sockets
// of its direct outbounds: each is written down with the address it was opened
// to and reaches a listener on loopback, the direct resolver for port 53.
func startXrayNameSession(t *testing.T, n *nameNet, prof routing.Profile, dns dnsconfig.Config, proxyMode bool) nameSession {
	t.Helper()
	sink := tcpSink(t).(*net.TCPAddr)
	direct := xrayDirectRoute
	t.Cleanup(func() { xrayDirectRoute = direct })
	xrayDirectRoute = func(_ context.Context, dst xrayNet.Destination) (xrayNet.Destination, string, error) {
		if dst.Address.Family().IsIP() && dst.Address.IP().IsLoopback() {
			return dst, "", nil
		}
		n.note("direct to " + dst.NetAddr())
		if dst.Port == 53 {
			resolver, err := xrayNet.ParseDestination(strings.Replace(n.directResolver, "//", "", 1))
			return resolver, "", err
		}
		if dst.Network == xrayNet.Network_TCP {
			dst.Port = xrayNet.Port(sink.Port)
		}
		dst.Address = xrayNet.IPAddress(sink.IP)
		return dst, "", nil
	}

	s := newTestSession()
	s.links, s.opts = n.exits, engineOpts{routing: prof, dns: dns, sniffing: true, probeURL: "http://probe.test/"}
	started := &xrayNameSession{}
	if proxyMode {
		port, err := loopbackport.Pick()
		if err != nil {
			t.Fatal(err)
		}
		s.opts.proxyPort = port
		started.proxy = (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}).String()
	}
	res, err := s.buildXray()
	if err != nil {
		t.Fatal(err)
	}
	if started.run, err = s.startXray(res, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(started.run.closeAndWait)
	if !proxyMode {
		started.entry = xrayAppEntry(t, s, started.run.inst)
		started.names = started.entry
	}
	return started
}

func (s *xrayNameSession) open(t *testing.T, site string) net.Conn {
	t.Helper()
	if s.entry == nil {
		d, err := xproxy.SOCKS5("tcp", s.proxy, nil, xproxy.Direct)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := d.Dial("tcp", net.JoinHostPort(site, "443"))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	conn, err := s.entry.DialTCP(t.Context(), addrPortOf(&net.TCPAddr{IP: fakeAnswer(t, s.names, site, D.TypeA), Port: 443}))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestXray_NamesMeetAddressRules(t *testing.T) {
	testNamesMeetAddressRules(t, startXrayNameSession)
}

// enterAs is the session as the flows under another inbound's tag enter it.
func (s *xrayNameSession) enterAs(t *testing.T, tag string) *xrayNameSession {
	t.Helper()
	sniffing, err := xrayconfig.AppSniffing(true, false)
	if err != nil {
		t.Fatal(err)
	}
	return &xrayNameSession{run: s.run, names: s.names, entry: newXrayEntry(t, s.run.session, s.run.inst, tag, sniffing)}
}

// An app a process rule names is routed before any address is needed: one sent
// past the VPN has its names asked at the direct resolvers alone, and one sent
// through it has none asked.
func TestXray_AppsSentByProcessLookUpAsBefore(t *testing.T) {
	n := newNameNet(t)
	prof := countryDirect(routing.ModeProxyAll)
	prof.Tiers = append(prof.Tiers, routing.Tier{Direct: []string{"process:direct.exe"}, Proxy: []string{"process:tunneled.exe"}})
	s := startXrayNameSession(t, n, prof, n.dns(dnsconfig.ModeFakeIP), false).(*xrayNameSession)
	for _, app := range []struct {
		tag   string
		flows []namedFlow
	}{
		{xrayconfig.ForceDirectTag, []namedFlow{{"abroad.test", []string{"direct asks abroad.test", "direct to 8.8.4.4:443"}}}},
		{xrayconfig.ForceProxyTag, []namedFlow{{"home.test", []string{"exit to home.test:443"}}}},
		{xrayconfig.AppTrafficTag, []namedFlow{{"listed.test", []string{"direct asks listed.test", "direct to 8.8.4.4:443"}}}},
	} {
		requireNamedFlows(t, n, s.enterAs(t, app.tag), app.flows)
	}
}

// Without an answer a name takes the pool's choice, as with no rule by address:
// xray sends a flow no rule took to the first server, dead here.
func TestXray_UnansweredNameTakesThePoolsChoice(t *testing.T) {
	skipWhereObservatoryRaces(t)
	n := newNameNet(t)
	port, err := loopbackport.Pick()
	if err != nil {
		t.Fatal(err)
	}
	n.exits = append([]string{"socks://127.0.0.1:" + strconv.Itoa(port) + "#dead"}, n.exits...)
	n.silent.Store(true)
	s := startXrayNameSession(t, n, countryDirect(routing.ModeProxyAll), n.dns(dnsconfig.ModeFakeIP), false)
	// The pool takes the live server once it has probed both.
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		conn := s.open(t, "nowhere.test")
		defer conn.Close()
		time.Sleep(300 * time.Millisecond)
		if slices.Contains(n.left(0), "exit to nowhere.test:443") {
			return
		}
	}
	t.Fatalf("no flow reached the live server: %q", n.left(0))
}

// A datagram goes to the address its rule read, and the answer comes back from
// the address the app sent to. On any port but QUIC's it meets no rule by
// address, as on mihomo.
func TestXray_NamedDatagramsGoToTheirAddress(t *testing.T) {
	n := newNameNet(t)
	prof := countryDirect(routing.ModeProxyAll)
	// The tier's firewall reads where an answer comes from, here the stand-in.
	prof.Tiers[0].Direct = append(prof.Tiers[0].Direct, "127.0.0.1")
	s := startXrayNameSession(t, n, prof, n.dns(dnsconfig.ModeFakeIP), false).(*xrayNameSession)
	browsers := quicPort
	t.Cleanup(func() { quicPort = browsers })
	quicPort = uint16(udpEcho(t).(*net.UDPAddr).Port)
	echo := strconv.Itoa(int(quicPort))
	for _, flow := range []struct {
		site   string
		port   uint16
		left   []string
		echoed bool
	}{
		{"home.test", quicPort, []string{"direct to 193.0.0.7:" + echo, "exit asks home.test"}, true},
		{"abroad.test", quicPort, []string{"exit asks abroad.test", "exit to abroad.test:" + echo}, false},
		{"home.test", 7000, []string{"exit to home.test:7000"}, false},
	} {
		n.forget()
		fake := &net.UDPAddr{IP: fakeAnswer(t, s.entry, flow.site, D.TypeA), Port: int(flow.port)}
		pc, err := s.entry.DialUDP(addrPortOf(fake))
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		if flow.echoed {
			requireUDPRoundTrip(t, pc, fake, []byte("datagram"))
		} else if _, err := pc.WriteTo([]byte("datagram"), fake); err != nil {
			t.Fatal(err)
		}
		if got, want := n.left(len(flow.left)), flow.left; !slices.Equal(got, want) {
			t.Errorf("%s:%d: %q, want %q", flow.site, flow.port, got, want)
		}
	}
}

// xray's SOCKS server keeps a client's datagrams on the route of the first, so
// none of them goes by its site's address: the sites after it would go direct,
// their names asked of the direct resolver.
func TestXray_ProxyDatagramsOfSeveralSites(t *testing.T) {
	n := newNameNet(t)
	s := startXrayNameSession(t, n, countryDirect(routing.ModeProxyAll), n.dns(dnsconfig.ModeFakeIP), true).(*xrayNameSession)
	control, err := net.Dial("tcp", s.proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	reply := make([]byte, 10)
	_, _ = control.Write([]byte{5, 1, 0})
	_, _ = io.ReadFull(control, reply[:2])
	_, _ = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	if _, err := io.ReadFull(control, reply); err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(reply[8:]))})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, site := range []string{"home.test", "abroad.test"} {
		n.forget()
		packet := append([]byte{0, 0, 0, 3, byte(len(site))}, site...)
		_, _ = client.Write(append(binary.BigEndian.AppendUint16(packet, quicPort), "datagram"...))
		if got, want := n.left(1), []string{"exit to " + site + ":443"}; !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", site, got, want)
		}
	}
}

// What the core asks for the rules by address is no traffic of the user's, and
// its answers are no sign that the tunnel carries any.
func TestXray_NameLookupsAreNotTheUsersTraffic(t *testing.T) {
	n := newNameNet(t)
	s := startXrayNameSession(t, n, countryDirect(routing.ModeProxyAll), n.dns(dnsconfig.ModeFakeIP), false).(*xrayNameSession)
	requireNamedFlows(t, n, s, []namedFlow{{"home.test", []string{"exit asks home.test", "direct to 193.0.0.7:443"}}})
	if rx, tx := s.run.users.read(); rx != 0 || tx != 0 {
		t.Fatalf("counted %d received and %d sent", rx, tx)
	}
}

// No connection to a silent resolver outlives the time a flow waits, and a
// query for a record waits no longer than a flow either.
func TestXray_ASilentResolverIsLetGo(t *testing.T) {
	n := newNameNet(t)
	n.silent.Store(true)
	dns := n.dns(dnsconfig.ModeFakeIP)
	dns.Servers = append(dns.Servers, "tcp://8.8.8.8:53")
	s := startXrayNameSession(t, n, countryDirect(routing.ModeProxyAll), dns, false).(*xrayNameSession)
	asked := time.Now()
	sendQuery(t, s.entry, "home.test", D.TypeTXT)
	for !slices.Contains(n.left(0), "exit asks home.test TXT") {
		if time.Since(asked) > nameLookupLimit+time.Second {
			t.Fatalf("the query itself was not sent: %q", n.left(0))
		}
	}
	for _, site := range []string{"home.test", "mixed-1.test", "mixed-2.test", "mixed-3.test"} {
		defer s.open(t, site).Close()
	}
	// The query's own two attempts take 2 s each.
	time.Sleep(4500 * time.Millisecond)
	if open := n.asking.Load(); open != 0 {
		t.Fatalf("%d connections still open", open)
	}
}

// A query for a record of another type goes where a flow to its name goes, and
// the lookup it takes to know that asks the same resolvers.
func TestXray_RecordQueriesFollowTheirNamesAddresses(t *testing.T) {
	directAll := routing.Profile{Mode: routing.ModeDirectAll, DomainStrategy: "ipifnonmatch", Tiers: []routing.Tier{{Proxy: []string{"8.8.4.0/24"}}}}
	for _, c := range []struct {
		name    string
		prof    routing.Profile
		queries []namedFlow
	}{
		{"proxy-all", countryDirect(routing.ModeProxyAll), []namedFlow{
			{"home.test", []string{"exit asks home.test", "direct asks home.test TXT"}},
			{"abroad.test", []string{"exit asks abroad.test", "exit asks abroad.test TXT"}},
			{"router.test", []string{"exit asks router.test", "exit asks router.test TXT"}},
			{"text-only.test", []string{"exit asks text-only.test", "exit asks text-only.test TXT"}},
		}},
		{"direct-all", directAll, []namedFlow{
			{"abroad.test", []string{"direct asks abroad.test", "exit asks abroad.test TXT"}},
			{"home.test", []string{"direct asks home.test", "direct asks home.test TXT"}},
			// Without an address there, the module asks the next resolver too.
			{"text-only.test", []string{"direct asks text-only.test", "direct to 9.9.9.9:53", "direct asks text-only.test TXT"}},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newNameNet(t)
			s := startXrayNameSession(t, n, c.prof, n.dns(dnsconfig.ModeFakeIP), false).(*xrayNameSession)
			for _, query := range c.queries {
				n.forget()
				sendQuery(t, s.entry, query.site, D.TypeTXT)
				want := slices.Sorted(slices.Values(query.want))
				if got := n.left(len(want)); !slices.Equal(got, want) {
					t.Errorf("%s: %q, want %q", query.site, got, want)
				}
			}
		})
	}
}

// A lookup nobody answers does not hold up the session's end.
func TestXray_EndDuringALookup(t *testing.T) {
	n := newNameNet(t)
	n.silent.Store(true)
	s := startXrayNameSession(t, n, countryDirect(routing.ModeProxyAll), n.dns(dnsconfig.ModeFakeIP), false).(*xrayNameSession)
	conn := s.open(t, "home.test")
	defer conn.Close()
	if got := n.left(1); !slices.Equal(got, []string{"exit asks home.test"}) {
		t.Fatalf("%q, want the lookup alone", got)
	}
	began := time.Now()
	s.run.closeAndWait()
	if took := time.Since(began); took > time.Second {
		t.Fatalf("took %s", took)
	}
	if got := n.left(1); !slices.Equal(got, []string{"exit asks home.test"}) {
		t.Fatalf("after the end: %q", got)
	}
}
