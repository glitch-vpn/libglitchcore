//go:build !no_xray && !no_mihomo

package core

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/component/process"
	mihomoResolver "github.com/metacubex/mihomo/component/resolver"
	D "github.com/miekg/dns"
	xrayCore "github.com/xtls/xray-core/core"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

const recordResolverHost = "127.0.0.3"

func TestDNSRecordsFirefoxCanary(t *testing.T) {
	skipWhereMihomoRaces(t)
	const canary = dnsconfig.FirefoxCanary
	neighbors := []string{"sub." + canary, canary + "work"}
	mixed := strings.ToUpper(canary[:3]) + canary[3:]
	prof := routing.Profile{Mode: routing.ModeProxyAll}
	check := func(t *testing.T, ask recordAsker, name string, qtype uint16) {
		t.Helper()
		xray, mihomo, xTravel, mTravel := ask.both(t, name, qtype)
		if xray.Rcode != D.RcodeNameError || len(xray.Answer) != 0 || xTravel != "" {
			t.Errorf("xray %s: %s via %q, want local NXDOMAIN", D.Type(qtype), dnsSummary(xray), xTravel)
		}
		if mihomo.Rcode != D.RcodeNameError || len(mihomo.Answer) != 0 || mTravel != "" {
			t.Errorf("mihomo %s: %s via %q, want local NXDOMAIN", D.Type(qtype), dnsSummary(mihomo), mTravel)
		}
	}

	t.Run("fake-ip", func(t *testing.T) {
		ask := newRecordAsker(t, prof, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP})
		for _, qtype := range []uint16{D.TypeA, D.TypeAAAA, D.TypeHTTPS} {
			check(t, ask, canary, qtype)
		}
		check(t, ask, mixed, D.TypeA)
		for _, name := range neighbors {
			ask.fakeA(t, name)
		}
	})

	t.Run("hosts", func(t *testing.T) {
		ask := newRecordAsker(t, prof, dnsconfig.Config{
			Mode:  dnsconfig.ModeFakeIP,
			Hosts: map[string][]string{canary: {"192.0.2.8"}},
		})
		check(t, ask, canary, D.TypeA)
	})

	t.Run("fake-ip filter", func(t *testing.T) {
		ask := newRecordAsker(t, prof, dnsconfig.Config{
			Mode:         dnsconfig.ModeFakeIP,
			FakeIPFilter: []string{canary},
		})
		check(t, ask, canary, D.TypeA)
	})

	t.Run("block rule", func(t *testing.T) {
		blocked := routing.Profile{Mode: routing.ModeProxyAll, Tiers: []routing.Tier{{
			Block: []string{"domain:" + canary},
		}}}
		ask := newRecordAsker(t, blocked, dnsconfig.Config{Mode: dnsconfig.ModeNormal})
		check(t, ask, canary, D.TypeA)
		check(t, ask, canary, D.TypeTXT)
	})

	t.Run("normal", func(t *testing.T) {
		ask := newRecordAsker(t, prof, dnsconfig.Config{Mode: dnsconfig.ModeNormal})
		for _, qtype := range []uint16{D.TypeA, D.TypeAAAA, D.TypeHTTPS} {
			check(t, ask, mixed, qtype)
		}
		for _, name := range neighbors {
			xray, mihomo, xTravel, mTravel := ask.both(t, name, D.TypeA)
			want := netip.MustParseAddr("203.0.113.10")
			if xTravel != "proxy:"+recordResolverHost || mTravel != "proxy:"+recordResolverHost ||
				aRecord(t, xray) != want || aRecord(t, mihomo) != want {
				t.Errorf("%s: xray %s via %q, mihomo %s via %q, want upstream A %s", name, dnsSummary(xray), xTravel, dnsSummary(mihomo), mTravel, want)
			}
		}
	})
}

func TestDNSRecordsFollowTheName(t *testing.T) {
	skipWhereMihomoRaces(t)
	prof := routing.Profile{Mode: routing.ModeProxyAll, Tiers: []routing.Tier{{
		Block:  []string{"domain:blocked.test"},
		Direct: []string{"domain:direct.test"},
	}}}

	t.Run("plain", func(t *testing.T) {
		ask := newRecordAsker(t, prof, dnsconfig.Config{Mode: dnsconfig.ModeNormal})
		ask.same(t, "proxied.test", D.TypeTXT, "proxy:"+recordResolverHost)
		ask.same(t, "direct.test", D.TypeTXT, "direct:127.0.0.2")
		ask.same(t, "blocked.test", D.TypeTXT, "")
		ask.same(t, "proxied.test", D.TypeMX, "proxy:"+recordResolverHost)
		ask.same(t, "proxied.test", D.TypeSRV, "proxy:"+recordResolverHost)
		ask.same(t, "", D.TypeNS, "proxy:"+recordResolverHost)

	})

	t.Run("fake-ip", func(t *testing.T) {
		ask := newRecordAsker(t, prof, dnsconfig.Config{
			Mode:         dnsconfig.ModeFakeIP,
			FakeIPFilter: []string{"outside.test"},
		})
		ask.same(t, "proxied.test", D.TypeTXT, "proxy:"+recordResolverHost)
		ask.same(t, "direct.test", D.TypeTXT, "direct:127.0.0.2")
		ask.same(t, "blocked.test", D.TypeTXT, "")
		ask.same(t, "proxied.test", D.TypeHTTPS, "")
		ask.same(t, "outside.test", D.TypeHTTPS, "proxy:"+recordResolverHost)
		ask.same(t, "proxied.test", D.TypeSVCB, "")
		ask.same(t, "outside.test", D.TypeSVCB, "proxy:"+recordResolverHost)

		ask.fakeA(t, "proxied.test")
	})
}

func (a recordAsker) fakeA(t *testing.T, name string) {
	t.Helper()
	xray, mihomo, xTravel, mTravel := a.both(t, name, D.TypeA)
	if xTravel != "" || mTravel != "" {
		t.Fatalf("fake-ip A reached xray %q mihomo %q, want neither resolver", xTravel, mTravel)
	}
	xIP, mIP := aRecord(t, xray), aRecord(t, mihomo)
	if !netip.MustParsePrefix("198.19.0.0/16").Contains(xIP) {
		t.Fatalf("xray fake A %s, want 198.19.0.0/16", xIP)
	}
	if !netip.MustParsePrefix("198.18.0.0/16").Contains(mIP) {
		t.Fatalf("mihomo fake A %s, want 198.18.0.0/16", mIP)
	}
	t.Logf("%s fake addresses differ by pool: xray %s, mihomo %s", name, xIP, mIP)
}

type recordAsker struct {
	xray   func(t *testing.T, name string, qtype uint16) (*D.Msg, string)
	mihomo func(t *testing.T, name string, qtype uint16) (*D.Msg, string)
}

func TestDNSRecordWithoutAddressRouteStaysInTunnel(t *testing.T) {
	prof := routing.Profile{Mode: routing.ModeDirectAll, DomainStrategy: "IPIfNonMatch", Tiers: []routing.Tier{{
		Proxy: []string{"203.0.113.0/24"},
	}}}
	app, proxy, direct := xrayRecordSession(t, t.Context(), prof, dnsconfig.Config{})
	reply, travel := askXray(t, app, proxy, direct, "needs-address.test", D.TypeTXT)
	if travel != "proxy:"+recordResolverHost || len(reply.Answer) != 1 {
		t.Fatalf("got %q and %s", travel, dnsSummary(reply))
	}
	select {
	case seen := <-direct:
		t.Fatalf("resolver traffic escaped the proxy route through %q", seen)
	default:
	}
}

func TestDNSRecordWithIPOnDemandFollowsAddressRules(t *testing.T) {
	t.Run("block before proxy catch-all", func(t *testing.T) {
		prof := routing.Profile{Mode: routing.ModeProxyAll, DomainStrategy: "IPOnDemand", Tiers: []routing.Tier{{
			Block: []string{"203.0.113.0/24"},
		}}}
		app, proxy, direct := xrayRecordSession(t, t.Context(), prof, dnsconfig.Config{})
		reply, _ := askXray(t, app, proxy, direct, "blocked-by-address.test", D.TypeTXT)
		if reply.Rcode != D.RcodeRefused || len(reply.Answer) != 0 {
			t.Fatalf("want REFUSED, got %s", reply)
		}
	})
	t.Run("IPv4-only", func(t *testing.T) {
		prof := routing.Profile{Mode: routing.ModeDirectAll, DomainStrategy: "IPOnDemand", DisableIPv6: true, Tiers: []routing.Tier{{
			Proxy: []string{"192.0.2.0/24"},
		}}}
		app, proxy, direct := xrayRecordSession(t, t.Context(), prof, dnsconfig.Config{DisableIPv6: true})
		reply, traveled := askXray(t, app, proxy, direct, "direct-over-ipv4.test", D.TypeTXT)
		if len(reply.Answer) != 1 || traveled != "direct:127.0.0.2" && len(direct) != 1 {
			t.Fatalf("want a direct TXT answer, got %s via %q with %d queued direct requests", reply, traveled, len(direct))
		}
	})
	t.Run("static address", func(t *testing.T) {
		prof := routing.Profile{Mode: routing.ModeDirectAll, DomainStrategy: "IPOnDemand", Tiers: []routing.Tier{{
			Block: []string{"192.0.2.0/24"},
		}}}
		dns := dnsconfig.Config{Hosts: map[string][]string{"static.test": {"192.0.2.8"}}}
		app, proxy, direct := xrayRecordSession(t, t.Context(), prof, dns)
		reply, travel := askXray(t, app, proxy, direct, "static.test", D.TypeTXT)
		if reply.Rcode != D.RcodeRefused || travel != "" {
			t.Fatalf("want local REFUSED, got %s via %q", reply, travel)
		}
	})
}

func TestDirectNameIPv6(t *testing.T) {
	prof := routing.Profile{Mode: routing.ModeProxyAll, Tiers: []routing.Tier{{
		Direct: []string{"domain:direct.test"},
	}}}
	var answers directIPv6Answers
	ctx := xrayconfig.WithAppAAAAObserver(t.Context(), answers.record)
	entry, proxy, direct := xrayRecordSession(t, ctx, prof, dnsconfig.Config{})
	reply, travel := askXray(t, entry, proxy, direct, "direct.test", D.TypeAAAA)
	addr := netip.MustParseAddr("2001:db8::50")
	if travel != "direct:127.0.0.2" || len(reply.Answer) != 1 ||
		reply.Answer[0].String() != recordReply(reply).Answer[0].String() {
		t.Fatalf("AAAA traveled by %q and returned %s", travel, dnsSummary(reply))
	}

	previous := localCarriesIPv6
	t.Cleanup(func() { localCarriesIPv6 = previous })
	x := newTestSession()
	x.ipResolve.Store(ipResolveConfig{hasRouting: true, routing: prof, answerIsDirect: answers.lookup})
	dst := netip.AddrPortFrom(addr, 443)
	localCarriesIPv6 = func(netip.Addr, string) bool { return false }
	if got := x.admitTCPFlow(dst); got != tcpReset {
		t.Fatalf("direct name on an IPv4-only network: %v, want reset", got)
	}
	localCarriesIPv6 = func(netip.Addr, string) bool { return true }
	x.exitIPv6.Store(exitIPv6Absent)
	if got := x.admitTCPFlow(dst); got != tcpAdmit {
		t.Fatalf("direct name after local IPv6 returns: %v, want admit", got)
	}
	localCarriesIPv6 = func(netip.Addr, string) bool { return false }
	answers.record(addr, 60, false)
	x.exitIPv6.Store(exitIPv6Unknown)
	if got := x.admitTCPFlow(dst); got != tcpAdmit {
		t.Fatalf("address shared by direct and proxied names: %v, want admit", got)
	}

	t.Run("mihomo", func(t *testing.T) {
		skipWhereMihomoRaces(t)
		mProxy, mDirect := mihomoRecordSession(t, prof, dnsconfig.Config{})
		mReply, mTravel := askMihomo(t, mProxy, mDirect, "direct.test", D.TypeAAAA)
		if mTravel != "direct:127.0.0.2" || !answersEqual(reply, mReply) {
			t.Fatalf("mihomo AAAA traveled by %q and returned %s", mTravel, dnsSummary(mReply))
		}
		t.Log("Mihomo normal DNS answers the same AAAA without mapping it back to the name.")
	})
}

func newRecordAsker(t *testing.T, prof routing.Profile, dns dnsconfig.Config) recordAsker {
	t.Helper()
	xray, xProxied, xDirect := xrayRecordSession(t, t.Context(), prof, dns)
	mProxied, mDirect := mihomoRecordSession(t, prof, dns)
	return recordAsker{
		xray: func(t *testing.T, name string, qtype uint16) (*D.Msg, string) {
			t.Helper()
			return askXray(t, xray, xProxied, xDirect, name, qtype)
		},
		mihomo: func(t *testing.T, name string, qtype uint16) (*D.Msg, string) {
			t.Helper()
			return askMihomo(t, mProxied, mDirect, name, qtype)
		},
	}
}

func (a recordAsker) both(t *testing.T, name string, qtype uint16) (xray, mihomo *D.Msg, xTravel, mTravel string) {
	t.Helper()
	xray, xTravel = a.xray(t, name, qtype)
	mihomo, mTravel = a.mihomo(t, name, qtype)
	return xray, mihomo, xTravel, mTravel
}

func (a recordAsker) same(t *testing.T, name string, qtype uint16, travel string) {
	t.Helper()
	xray, mihomo, xTravel, mTravel := a.both(t, name, qtype)
	if xTravel != travel || mTravel != travel {
		t.Fatalf("%s %s travel xray %q mihomo %q, want %q", name, D.Type(qtype), xTravel, mTravel, travel)
	}
	if !answersEqual(xray, mihomo) {
		t.Fatalf("%s %s xray %s, mihomo %s", name, D.Type(qtype), dnsSummary(xray), dnsSummary(mihomo))
	}
	if travel != "" && len(xray.Answer) == 0 {
		t.Fatalf("%s %s upstream returned no records", name, D.Type(qtype))
	}
	if travel == "" && len(xray.Answer) != 0 {
		t.Fatalf("%s %s unexpectedly returned %s", name, D.Type(qtype), dnsSummary(xray))
	}
	if qtype == D.TypeTXT && name == "blocked.test" && (xray.Rcode != D.RcodeRefused || mihomo.Rcode != D.RcodeRefused) {
		t.Fatalf("blocked TXT xray rcode %d, mihomo rcode %d, want refused", xray.Rcode, mihomo.Rcode)
	}
}

func xrayRecordSession(t *testing.T, ctx context.Context, prof routing.Profile, dns dnsconfig.Config) (xrayEntry, chan string, chan string) {
	t.Helper()
	dns, socksPort, proxied, fromDevice := recordResolvers(t, dns)
	inst, err := xrayCore.NewWithContext(ctx, socksProxiedConfig(t, prof, socksPort, dns))
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return xrayAppEntry(t, newTestSession(), inst), proxied, fromDevice
}

// A lookup through one server asks a resolver on the local networks where the
// session asks it: past the tunnel, or through it when nothing goes direct.
func TestALookupThroughAServerAsksALocalResolverAsTheSessionDoes(t *testing.T) {
	for want, prof := range map[string]routing.Profile{
		"direct:127.0.0.2":            {Tiers: []routing.Tier{{Direct: []string{"domain:direct.test"}}}},
		"proxy:" + recordResolverHost: {},
	} {
		direct, proxied := make(chan string, 32), make(chan string, 32)
		dns := dnsconfig.Config{Servers: []string{"tcp://" + recordResolverHost}}
		if len(prof.Tiers) > 0 {
			dns.Servers = []string{listenRecordUDP(t, net.IPv4(127, 0, 0, 2), direct)}
		}
		res, err := xrayconfig.BuildConfigPreResolvedBy([]string{vlessTestLink}, xrayconfig.BalancerOptions{}, prof, "none", nil)
		if err != nil {
			t.Fatal(err)
		}
		inst, err := xrayCore.New(socksProxiedConfig(t, prof, socksRecorderWithHandler(t, proxied, serveRecordDNS), dns))
		if err != nil {
			t.Fatal(err)
		}
		if err := inst.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = inst.Close() })
		ip, err := xrayconfig.LookUpThrough(t.Context(), inst, res.RouteTarget, "ForceIPv4", xrayconfig.SessionLookup(res.Config, dns), "page.test")
		if travel := awaitTravel(proxied, direct, 300*time.Millisecond); err != nil || ip.String() != "203.0.113.10" || travel != want {
			t.Errorf("got %v, %v by %q, want it by %q", ip, err, travel, want)
		}
	}
}

func askXray(t *testing.T, app xrayEntry, proxied, fromDevice chan string, name string, qtype uint16) (*D.Msg, string) {
	t.Helper()
	drainStrings(proxied)
	drainStrings(fromDevice)
	resolver := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 2), Port: 53}
	pc, err := app.DialUDP(addrPortOf(resolver))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer pc.Close()
	q := new(D.Msg)
	q.SetQuestion(name+".", qtype)
	query, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(query, resolver); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("%s %s: %v", name, D.Type(qtype), err)
	}
	msg := new(D.Msg)
	if err := msg.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	return msg, awaitTravel(proxied, fromDevice, 300*time.Millisecond)
}

func mihomoRecordSession(t *testing.T, prof routing.Profile, dns dnsconfig.Config) (chan string, chan string) {
	t.Helper()
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	cfgDNS, socksPort, proxied, fromDevice := recordResolvers(t, dns)
	inbound := mihomoconfig.Inbound{Tun: &mihomoconfig.TunInbound{DNS: cfgDNS, ProcessFirst: true}}
	cfg, err := mihomoconfig.BuildConfig([]string{vlessTestLink}, inbound, mihomoconfig.Options{}, prof)
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	cfg.General.FindProcessMode = process.FindProcessOff
	target := mihomoconfig.Target([]string{vlessTestLink})
	recorder, err := adapter.ParseProxy(map[string]any{"name": target, "type": "socks5", "server": "127.0.0.1", "port": socksPort})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Proxies[target] = recorder
	applyMihomoConfig(cfg, inbound, false, prof, true)
	return proxied, fromDevice
}

func askMihomo(t *testing.T, proxied, fromDevice chan string, name string, qtype uint16) (*D.Msg, string) {
	t.Helper()
	drainStrings(proxied)
	drainStrings(fromDevice)
	q := new(D.Msg)
	q.SetQuestion(name+".", qtype)
	msg, err := mihomoResolver.ServeMsg(t.Context(), q)
	if err != nil {
		t.Fatalf("mihomo %s %s: %v", name, D.Type(qtype), err)
	}
	return msg, awaitTravel(proxied, fromDevice, 300*time.Millisecond)
}

func awaitTravel(proxied, fromDevice <-chan string, wait time.Duration) string {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case s := <-proxied:
		return s
	case s := <-fromDevice:
		return s
	case <-timer.C:
		return ""
	}
}

func drainStrings(ch chan string) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func answersEqual(a, b *D.Msg) bool {
	if a == nil || b == nil || a.Rcode != b.Rcode || len(a.Answer) != len(b.Answer) {
		return false
	}
	for i := range a.Answer {
		if a.Answer[i].String() != b.Answer[i].String() {
			return false
		}
	}
	return true
}

func dnsSummary(m *D.Msg) string {
	if m == nil {
		return "nil"
	}
	parts := []string{"rcode=" + strconv.Itoa(m.Rcode)}
	for _, rr := range m.Answer {
		parts = append(parts, rr.String())
	}
	return strings.Join(parts, " ")
}

func aRecord(t *testing.T, m *D.Msg) netip.Addr {
	t.Helper()
	if m == nil || m.Rcode != D.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("want one A, got %s", dnsSummary(m))
	}
	a, ok := m.Answer[0].(*D.A)
	if !ok || a.A.To4() == nil {
		t.Fatalf("want an A, got %s", dnsSummary(m))
	}
	addr, ok := netip.AddrFromSlice(a.A.To4())
	if !ok {
		t.Fatalf("bad A %v", a.A)
	}
	return addr
}

func recordResolvers(t *testing.T, dns dnsconfig.Config) (dnsconfig.Config, int, chan string, chan string) {
	t.Helper()
	direct, proxied := make(chan string, 32), make(chan string, 32)
	dns.Servers = []string{"tcp://" + recordResolverHost + ":53"}
	dns.DirectServers = []string{listenRecordUDP(t, net.IPv4(127, 0, 0, 2), direct)}
	port := socksRecorderWithHandler(t, proxied, serveRecordDNS)
	return dns, port, proxied, direct
}

func listenRecordUDP(t *testing.T, host net.IP, seen chan<- string) string {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: host})
	if err != nil {
		t.Fatalf("listen udp %s: %v", host, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := new(D.Msg)
			if req.Unpack(buf[:n]) != nil || len(req.Question) == 0 {
				continue
			}
			seen <- "direct:" + host.String()
			packed, err := recordReply(req).Pack()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(packed, from)
		}
	}()
	return pc.LocalAddr().String()
}

func serveRecordDNS(c net.Conn) {
	stream := &D.Conn{Conn: c}
	for {
		req, err := stream.ReadMsg()
		if err != nil || len(req.Question) != 1 {
			return
		}
		if err := stream.WriteMsg(recordReply(req)); err != nil {
			return
		}
	}
}

func recordReply(req *D.Msg) *D.Msg {
	reply := new(D.Msg)
	reply.SetReply(req)
	q := req.Question[0]
	hdr := D.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: D.ClassINET, Ttl: 60}
	switch q.Qtype {
	case D.TypeA:
		reply.Answer = []D.RR{&D.A{Hdr: hdr, A: net.IPv4(203, 0, 113, 10)}}
	case D.TypeAAAA:
		reply.Answer = []D.RR{&D.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8::50")}}
	case D.TypeTXT:
		reply.Answer = []D.RR{&D.TXT{Hdr: hdr, Txt: []string{"hello"}}}
	case D.TypeMX:
		reply.Answer = []D.RR{&D.MX{Hdr: hdr, Preference: 10, Mx: "mail." + q.Name}}
	case D.TypeSRV:
		reply.Answer = []D.RR{&D.SRV{Hdr: hdr, Priority: 0, Weight: 1, Port: 443, Target: "svc." + q.Name}}
	case D.TypeNS:
		reply.Answer = []D.RR{&D.NS{Hdr: hdr, Ns: "ns.test."}}
	case D.TypeHTTPS, D.TypeSVCB:
		binding := D.SVCB{Hdr: hdr, Priority: 1, Target: ".", Value: []D.SVCBKeyValue{
			&D.SVCBIPv4Hint{Hint: []net.IP{net.IPv4(203, 0, 113, 10)}},
			&D.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::50")}},
		}}
		if q.Qtype == D.TypeHTTPS {
			reply.Answer = []D.RR{&D.HTTPS{SVCB: binding}}
		} else {
			reply.Answer = []D.RR{&binding}
		}
	}
	return reply
}
