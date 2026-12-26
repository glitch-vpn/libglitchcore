//go:build !no_xray && !no_mihomo

package core

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgDevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	D "github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"golang.org/x/crypto/curve25519"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

const (
	tunnelPageAddress = "10.66.0.1"
	generalAddress    = "203.0.113.53"
	directAddress     = "203.0.113.54"
	directPageAddress = "203.0.113.80"
	tunnelPageIPv6    = "2001:db8:66::1"
)

// askedNames are the names a resolver was asked for, by "inside" for the ones
// that came out of a server's tunnel, or the resolver's address for the ones
// that left past it, and by "page" for the pages a server's tunnel opened.
type askedNames struct {
	mu   sync.Mutex
	seen map[string][]string
}

func (a *askedNames) add(where, name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if name = strings.TrimSuffix(name, "."); !slices.Contains(a.seen[where], name) {
		a.seen[where] = append(a.seen[where], name)
	}
}

func (a *askedNames) at(where string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.seen[where])
}

// answering gives every name the address, but a resolver's its own.
func answering(names *askedNames, where, address string) D.Handler {
	return D.HandlerFunc(func(w D.ResponseWriter, query *D.Msg) {
		reply, q := new(D.Msg).SetReply(query), query.Question[0]
		names.add(where, q.Name)
		ip := net.ParseIP(address)
		if q.Name == "resolver.test." {
			ip = net.ParseIP(generalAddress)
		}
		if q.Qtype == D.TypeAAAA && ip.To4() == nil {
			reply.Answer = []D.RR{&D.AAAA{Hdr: D.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}, AAAA: ip}}
		} else if q.Qtype == D.TypeA && ip.To4() != nil {
			reply.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}, A: ip}}
		}
		_ = w.WriteMsg(reply)
	})
}

// wireGuardExit is a server on loopback with a page behind it and resolvers at
// the addresses given, and gives the outbound of a document that opens its tunnel
// at host. The tunnel has the family of the first resolver alone.
func wireGuardExit(t *testing.T, names *askedNames, resolvers ...string) (outbound func(host string) string) {
	t.Helper()
	pageAddress, client := tunnelPageAddress, "10.66.0.2/32"
	if net.ParseIP(resolvers[0]).To4() == nil {
		pageAddress, client = tunnelPageIPv6, "2001:db8:66::2/128"
	}
	newKey := func() (private, public []byte) {
		private = make([]byte, 32)
		_, _ = rand.Read(private)
		public, err := curve25519.X25519(private, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		return private, public
	}
	serverPrivate, serverPublic := newKey()
	clientPrivate, clientPublic := newKey()
	port, err := loopbackport.Pick()
	if err != nil {
		t.Fatal(err)
	}
	addresses := []netip.Addr{netip.MustParseAddr(pageAddress)}
	for _, resolver := range resolvers {
		addresses = append(addresses, netip.MustParseAddr(resolver))
	}
	device, tunnel, err := netstack.CreateNetTUN(addresses, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := awgDevice.NewDevice(device, conn.NewDefaultBind(), awgDevice.NewLogger(awgDevice.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s\n",
		hex.EncodeToString(serverPrivate), port, hex.EncodeToString(clientPublic), client)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	for _, address := range resolvers {
		queries, err := tunnel.ListenUDP(&net.UDPAddr{IP: net.ParseIP(address), Port: 53})
		if err != nil {
			t.Fatal(err)
		}
		answer := answering(names, "inside", pageAddress)
		resolver := &D.Server{PacketConn: queries, Handler: answer}
		go func() { _ = resolver.ActivateAndServe() }()
		t.Cleanup(func() { _ = queries.Close() })
		overTCP, err := tunnel.ListenTCP(&net.TCPAddr{IP: net.ParseIP(address), Port: 53})
		if err != nil {
			t.Fatal(err)
		}
		streaming := &D.Server{Listener: overTCP, Handler: answer}
		go func() { _ = streaming.ActivateAndServe() }()
		t.Cleanup(func() { _ = overTCP.Close() })
		streams, err := tunnel.ListenTCP(&net.TCPAddr{IP: net.ParseIP(address), Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		overHTTP := &http.Server{Handler: resolverOverHTTP(answer), Protocols: new(http.Protocols)}
		overHTTP.Protocols.SetUnencryptedHTTP2(true)
		go func() { _ = overHTTP.Serve(streams) }()
		t.Cleanup(func() { _ = overHTTP.Close() })
	}
	page, err := tunnel.ListenTCP(&net.TCPAddr{IP: net.ParseIP(pageAddress), Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	pages := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		names.add("page", r.Host)
		_, _ = w.Write([]byte("inside"))
	})}
	go func() { _ = pages.Serve(page) }()
	t.Cleanup(func() { _ = pages.Close() })
	echo, err := tunnel.ListenUDP(&net.UDPAddr{IP: net.ParseIP(pageAddress), Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		datagram := make([]byte, 1500)
		for {
			n, from, err := echo.ReadFrom(datagram)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(datagram[:n], from)
		}
	}()
	return func(host string) string {
		return fmt.Sprintf(`{"protocol":"wireguard","settings":{"address":[%q],"secretKey":%q,"peers":[{"publicKey":%q,"endpoint":"%s:%d"}]}}`,
			client, base64.StdEncoding.EncodeToString(clientPrivate), base64.StdEncoding.EncodeToString(serverPublic), host, port)
	}
}

// resolverOverHTTP answers a DNS message in the body of a request.
func resolverOverHTTP(answer D.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		query := new(D.Msg)
		if query.Unpack(wire) != nil {
			http.Error(w, "no query", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		answer.ServeDNS(httpAnswer{w: w}, query)
	})
}

type httpAnswer struct {
	D.ResponseWriter
	w http.ResponseWriter
}

func (a httpAnswer) WriteMsg(reply *D.Msg) error {
	wire, err := reply.Pack()
	if err != nil {
		return err
	}
	_, err = a.w.Write(wire)
	return err
}

func documentOf(t *testing.T, outbounds ...string) string {
	t.Helper()
	link, err := documentlink.Encode(documentlink.Xray, "server", []byte("["+strings.Join(outbounds, ",")+"]"))
	if err != nil {
		t.Fatal(err)
	}
	return link
}

// catchDirectDials keeps what the session sends past its servers on this
// machine: a resolver's queries are told to names, a page answers "outside".
func catchDirectDials(t *testing.T, names *askedNames) {
	t.Helper()
	stubs := map[string]xrayNet.Destination{}
	// Both ways to the general resolver name the same page, so only the count of
	// names tells them apart.
	for address, answer := range map[string]string{generalAddress: tunnelPageAddress, directAddress: directPageAddress} {
		queries, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = queries.Close() })
		resolver := &D.Server{PacketConn: queries, Handler: answering(names, address, answer)}
		go func() { _ = resolver.ActivateAndServe() }()
		stubs[address] = xrayNet.DestinationFromAddr(queries.LocalAddr())
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("outside")) }))
	t.Cleanup(page.Close)
	stubs[directPageAddress] = xrayNet.DestinationFromAddr(page.Listener.Addr())
	route := xrayDirectRoute
	t.Cleanup(func() { xrayDirectRoute = route })
	xrayDirectRoute = func(_ context.Context, to xrayNet.Destination) (xrayNet.Destination, string, error) {
		stub, ok := stubs[to.Address.String()]
		if !ok {
			return to, "", fmt.Errorf("a direct dial to %s", to)
		}
		return stub, "", nil
	}
}

func startDocumentSession(t *testing.T, links []string, opts map[string]string, dns dnsconfig.Config) (xrayEntry, *xrayRun) {
	t.Helper()
	// xray races with itself over the error of a failed health check, so the
	// check's page is one the servers open.
	all := map[string]string{"resolveExternalIp": "0", "disableIPv6": "1", "localNetworksDirect": "1", "routingMode": "proxy-all", "probeUrl": "http://health.test/"}
	maps.Copy(all, opts)
	o, err := optsFromRequest(EngineStartRequest{Opts: all, DNSConfig: &dns}, "xray")
	if err != nil {
		t.Fatal(err)
	}
	s := &engineSession{links: links, opts: o}
	built, err := s.buildXray()
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.startXray(built, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(run.close)
	return xrayAppEntry(t, s, run.inst), run
}

// openPage does what a browser does behind the TUN: asks the adapter's resolver
// for the name and dials what it answered.
func openPage(t *testing.T, app xrayEntry, name string) string {
	t.Helper()
	ip := fakeAnswer(t, app, name, D.TypeA)
	if ip == nil {
		return "no address"
	}
	conn, err := app.DialTCP(t.Context(), addrPortOf(&net.TCPAddr{IP: ip, Port: 80}))
	if err != nil {
		return err.Error()
	}
	return pageOver(conn, name)
}

func pageOver(conn net.Conn, name string) string {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", name)
	reply, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "no page"
	}
	defer reply.Body.Close()
	body := make([]byte, 16)
	n, _ := reply.Body.Read(body)
	return string(body[:n])
}

// What a tunnel carries is looked up in it, and a direct name by the resolvers
// chosen for direct names.
func TestXrayWireGuard_NamesOfPagesStayInTheTunnel(t *testing.T) {
	const directRule = `[{"direct":["domain:direct.test"]}]`
	proxyPort, err := loopbackport.Pick()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		servers int
		host    string
		mode    string
		general string
		direct  []string // the resolvers chosen for direct names
		opts    map[string]string
		asked   string // the resolver a direct name is asked of, "" for no direct rule
	}{
		"no rules":                    {mode: dnsconfig.ModeFakeIP},
		"no rules, a direct resolver": {mode: dnsconfig.ModeFakeIP, direct: []string{directAddress}},
		"a direct name":               {mode: dnsconfig.ModeFakeIP, opts: map[string]string{"routingTiers": directRule}, asked: generalAddress},
		"a direct name, a direct resolver": {
			mode: dnsconfig.ModeFakeIP, direct: []string{directAddress}, opts: map[string]string{"routingTiers": directRule}, asked: directAddress,
		},
		"a direct address": {
			mode: dnsconfig.ModeFakeIP, direct: []string{directAddress}, opts: map[string]string{"routingTiers": `[{"direct":["198.51.100.0/24"]}]`},
		},
		"a pool": {servers: 2, mode: dnsconfig.ModeFakeIP, direct: []string{directAddress}, opts: map[string]string{"routingTiers": directRule}, asked: directAddress},
		"a server given by name": {
			host: "server.test", mode: dnsconfig.ModeFakeIP, direct: []string{directAddress}, opts: map[string]string{"routingTiers": directRule}, asked: directAddress,
		},
		"a resolver given by name": {
			mode: dnsconfig.ModeFakeIP, general: "resolver.test", direct: []string{directAddress}, opts: map[string]string{"routingTiers": directRule}, asked: directAddress,
		},
		"a resolver over HTTP given by name": {
			mode: dnsconfig.ModeFakeIP, general: "h2c://resolver.test/dns-query", direct: []string{directAddress}, opts: map[string]string{"routingTiers": directRule}, asked: directAddress,
		},
		"direct but for the page": {
			mode: dnsconfig.ModeFakeIP, direct: []string{directAddress}, asked: directAddress,
			opts: map[string]string{"routingMode": "direct-all", "routingTiers": `[{"proxy":["domain:page.test"]}]`},
		},
		"IPIfNonMatch":                    {mode: dnsconfig.ModeFakeIP, opts: map[string]string{"domainStrategy": "ipifnonmatch", "routingTiers": directRule}},
		"IPOnDemand":                      {mode: dnsconfig.ModeFakeIP, opts: map[string]string{"domainStrategy": "ipondemand", "routingTiers": directRule}},
		"fake-ip off":                     {direct: []string{directAddress}, opts: map[string]string{"routingTiers": directRule}, asked: directAddress},
		"fake-ip off, no rules":           {direct: []string{directAddress}},
		"a proxy with no resolver chosen": {general: "none", opts: map[string]string{"disableIPv6": "0", "proxyPort": strconv.Itoa(proxyPort)}},
		"fake-ip off, IPv6 as it is":      {opts: map[string]string{"disableIPv6": "0"}},
	} {
		t.Run(name, func(t *testing.T) {
			names := &askedNames{seen: map[string][]string{}}
			catchDirectDials(t, names)
			// The device's resolver finds the server's name only once it is dialed.
			network := useNetwork(t, map[string]string{device: denies})
			xrayServerRoute = func(_ context.Context, to xrayNet.Destination) (xrayNet.Destination, string, error) {
				to.Address = xrayNet.LocalHostIP
				return to, "", nil
			}
			var links []string
			for range max(c.servers, 1) {
				// The tunnel's device asks 1.1.1.1 for the name of a resolver.
				links = append(links, documentOf(t, wireGuardExit(t, names, generalAddress, dnsconfig.DefaultResolver)(cmp.Or(c.host, "127.0.0.1"))))
			}
			dns := dnsconfig.Config{Mode: c.mode, Servers: []string{cmp.Or(c.general, generalAddress)}, DirectServers: c.direct}
			if c.general == "none" {
				dns.Servers = nil
			}
			app, run := startDocumentSession(t, links, c.opts, dns)
			network.say(device, truth)
			if c.servers > 1 {
				pickServer(t, run, 1)
			}

			if page := openPage(t, app, "page.test"); page != "inside" {
				t.Errorf("the page of the tunnel: %s", page)
			}
			if c.mode == dnsconfig.ModeFakeIP {
				datagrams := &net.UDPAddr{IP: fakeAnswer(t, app, "datagrams.page.test", D.TypeA), Port: 443}
				flow, err := app.DialUDP(addrPortOf(datagrams))
				if err != nil {
					t.Fatal(err)
				}
				requireUDPRoundTrip(t, flow, datagrams, []byte("datagram"))
				_ = flow.Close()
			}
			if probe, err := run.dialBy(xrayconfig.ExitEchoTag, "")(t.Context(), "tcp", "probe.test:80"); err != nil {
				t.Errorf("a dial of the core's own: %v", err)
			} else if page := pageOver(probe, "probe.test"); page != "inside" {
				t.Errorf("the page of the core's own dial: %s", page)
			}
			if outside := append(names.at(generalAddress), names.at(directAddress)...); len(outside) != 0 {
				t.Errorf("asked past the tunnel: %v", outside)
			}
			if inside := names.at("inside"); !slices.Contains(inside, "page.test") || !slices.Contains(inside, "probe.test") {
				t.Errorf("asked in the tunnel: %v", inside)
			}
			if c.asked == "" {
				return
			}
			openPage(t, app, "direct.test")
			if asked := names.at(c.asked); !slices.Equal(asked, []string{"direct.test"}) || slices.Contains(names.at("inside"), "direct.test") {
				t.Errorf("the direct name's resolver was asked %v, the tunnel's %v", asked, names.at("inside"))
			}
		})
	}
}

// With no resolver chosen a tunnel is asked at an address it has a way to.
func TestXrayWireGuard_DefaultResolverOfATunnelWithIPv6Alone(t *testing.T) {
	ipv4, ipv6 := []string{dnsconfig.DefaultResolver}, []string{dnsconfig.DefaultResolverIPv6}
	for name, c := range map[string]struct {
		exits   [][]string
		servers []string
	}{
		"alone":                  {exits: [][]string{ipv6}},
		"alone, two resolvers":   {exits: [][]string{ipv6}, servers: []string{dnsconfig.DefaultResolver, "8.8.8.8"}},
		"alone, the other first": {exits: [][]string{ipv6}, servers: []string{"8.8.8.8", dnsconfig.DefaultResolver}},
		"first in a pool":        {exits: [][]string{ipv6, ipv4}},
		"second in a pool":       {exits: [][]string{ipv4, ipv6}},
	} {
		exits := c.exits
		for i := range exits {
			t.Run(fmt.Sprintf("%s, by server %d", name, i), func(t *testing.T) {
				names := &askedNames{seen: map[string][]string{}}
				catchDirectDials(t, names)
				var links []string
				for _, resolvers := range exits {
					links = append(links, documentOf(t, wireGuardExit(t, names, resolvers...)("127.0.0.1")))
				}
				app, run := startDocumentSession(t, links, map[string]string{"disableIPv6": "0"}, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: c.servers})
				if len(exits) > 1 {
					pickServer(t, run, i)
				}
				start := time.Now()
				if page := openPage(t, app, "page.test"); page != "inside" {
					t.Errorf("the page of the tunnel: %s", page)
				}
				if took := time.Since(start); took > 3*time.Second {
					t.Errorf("the page took %s", took)
				}
				dial, release := run.dialServer(links[i])
				defer release()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				if conn, err := dial(ctx, "tcp", "ping.test:80"); err != nil {
					t.Errorf("the ping: %v", err)
				} else if page := pageOver(conn, "ping.test"); page != "inside" {
					t.Errorf("the ping's page: %s", page)
				}
			})
		}
	}
}

// pickServer has the balancer pick the server at i. By itself it reads the
// observatory's report without a lock, a race of xray's own.
func pickServer(t *testing.T, run *xrayRun, i int) {
	t.Helper()
	router := run.inst.GetFeature(routing.RouterType()).(routing.BalancerOverrider)
	if err := router.SetOverrideTarget(run.profile.RouteTarget, run.profile.OutboundTags[i]); err != nil {
		t.Fatal(err)
	}
}

// A server that takes names gets the name, whatever the pool's first one needs.
func TestXrayWireGuard_PoolLeavesTheNameToAServerThatTakesIt(t *testing.T) {
	names := &askedNames{seen: map[string][]string{}}
	catchDirectDials(t, names)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		names.add("proxy", r.Host)
		conn, both, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		if _, err := http.ReadRequest(both.Reader); err == nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproxy")
		}
	}))
	t.Cleanup(proxy.Close)
	address := proxy.Listener.Addr().(*net.TCPAddr)
	links := []string{
		documentOf(t, wireGuardExit(t, names, generalAddress, dnsconfig.DefaultResolver)("127.0.0.1")),
		documentOf(t, fmt.Sprintf(`{"protocol":"http","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}`, address.Port)),
	}
	app, run := startDocumentSession(t, links, nil, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{generalAddress}})
	pickServer(t, run, 1)

	if page := openPage(t, app, "page.test"); page != "proxy" {
		t.Errorf("the page of the server that takes names: %s", page)
	}
	conn, err := run.dialBy(xrayconfig.ExitEchoTag, "")(t.Context(), "tcp", "probe.test:80")
	if err != nil {
		t.Fatalf("a dial of the core's own: %v", err)
	}
	pageOver(conn, "probe.test")
	if got := names.at("proxy"); !slices.Contains(got, "page.test:80") || !slices.Contains(got, "probe.test:80") {
		t.Errorf("the server that takes names was given %v", got)
	}

	pickServer(t, run, 0)
	if page := openPage(t, app, "other.test"); page != "inside" {
		t.Errorf("the page of the tunnel: %s", page)
	}
}

// The hosts name a resolver where nothing in the tunnel would.
func TestXrayWireGuard_HostsNameTheResolver(t *testing.T) {
	for _, resolver := range []string{"resolver.test", "tcp://resolver.test:53", "h2c://resolver.test/dns-query"} {
		t.Run(resolver, func(t *testing.T) {
			names := &askedNames{seen: map[string][]string{}}
			catchDirectDials(t, names)
			link := documentOf(t, wireGuardExit(t, names, generalAddress)("127.0.0.1"))
			app, run := startDocumentSession(t, []string{link}, nil, dnsconfig.Config{
				Mode: dnsconfig.ModeFakeIP, Servers: []string{resolver}, Hosts: map[string][]string{"resolver.test": {"2001:db8::53", generalAddress}},
			})
			if page := openPage(t, app, "page.test"); page != "inside" {
				t.Errorf("the page of the tunnel: %s", page)
			}
			dial, release := run.dialServer(link)
			defer release()
			if conn, err := dial(t.Context(), "tcp", "ping.test:80"); err != nil {
				t.Errorf("the ping: %v", err)
			} else if page := pageOver(conn, "ping.test"); page != "inside" {
				t.Errorf("the ping's page: %s", page)
			}
		})
	}
}

// The router does not look up the core's own names: its resolvers may be asked
// past the tunnel.
func TestXrayWireGuard_CoresOwnNamesStayFromTheRouter(t *testing.T) {
	names := &askedNames{seen: map[string][]string{}}
	catchDirectDials(t, names)
	link := documentOf(t, wireGuardExit(t, names, generalAddress)("127.0.0.1"))
	_, run := startDocumentSession(t, []string{link}, map[string]string{"routingMode": "direct-all", "domainStrategy": "ipondemand"},
		dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{generalAddress}, DirectServers: []string{directAddress}})
	conn, err := run.dialBy(xrayconfig.ExitEchoTag, "")(t.Context(), "tcp", "probe.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if page := pageOver(conn, "probe.test"); page != "inside" {
		t.Errorf("the page of the core's own dial: %s", page)
	}
	if outside := append(names.at(generalAddress), names.at(directAddress)...); len(outside) != 0 {
		t.Errorf("asked past the tunnel: %v", outside)
	}
}
