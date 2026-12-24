package core

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/conninspect"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// nameNet is the network around a session under test: a SOCKS server for the
// session's exit, with the general resolver behind it, and a direct resolver
// on loopback. It writes down every question and every flow that left, as
// "<exit|direct> asks <name>" and "<exit|direct> to <address>"; a question for
// a TXT record ends in TXT. A name under dead.test is never
// answered, and one no zone holds, made up by the core, reads x.invalid.
type nameNet struct {
	answers map[string][]string
	delay   time.Duration
	silent  atomic.Bool
	// asking is how many connections to a resolver are open.
	asking atomic.Int32

	exits          []string // links
	directResolver string

	mu   sync.Mutex
	seen []string
}

// nameNetResolver is the general resolver, off the local networks.
const nameNetResolver = "tcp://9.9.9.9:53"

// The country the rules send direct is 193.0.0.0/8 here, and 194.0.0.0/8 is
// blocked.
func newNameNet(t *testing.T) *nameNet {
	t.Helper()
	n := &nameNet{answers: map[string][]string{
		"home.test":     {"193.0.0.7"},
		"abroad.test":   {"8.8.4.4"},
		"mixed-1.test":  {"193.0.0.7", "8.8.4.4", "8.8.8.8"},
		"mixed-2.test":  {"8.8.4.4", "193.0.0.7", "8.8.8.8"},
		"mixed-3.test":  {"8.8.4.4", "8.8.8.8", "193.0.0.7"},
		"listed.test":   {"8.8.4.4"},
		"router.test":   {"192.168.1.1"},
		"rebound.test":  {"192.168.1.1", "8.8.4.4"},
		"blocked.test":  {"193.0.0.7", "194.0.0.7"},
		"narrow.test":   {"193.0.0.77"},
		"another.test":  {"193.0.0.8"},
		"answered.test": {"193.0.0.9"},
		"two.test":      {"193.0.0.7", "8.8.4.4"},
	}}
	n.exits = []string{n.server(t, "exit")}
	port, err := loopbackport.Pick()
	if err != nil {
		t.Fatal(err)
	}
	serveOnLoopback(t, port, func(c net.Conn) { n.serveDNS(c, "direct") })
	n.directResolver = "tcp://127.0.0.2:" + strconv.Itoa(port)
	return n
}

func serveOnLoopback(t *testing.T, port int, serve func(net.Conn)) {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(port)))
	if err != nil {
		t.Skipf("listen on 127.0.0.2:%d: %v", port, err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go acceptEach(l, serve)
}

func acceptEach(l net.Listener, serve func(net.Conn)) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			serve(c)
		}()
	}
}

// server is the link of a server of its own, whose flows and questions are
// written down under name.
func (n *nameNet) server(t *testing.T, name string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go acceptEach(l, func(c net.Conn) {
		dst, ok := acceptSOCKS(c, func(dst string) { n.note(name + " to " + dst) })
		switch {
		case !ok:
		case strings.HasSuffix(dst, ":53"):
			n.serveDNS(c, name)
		case strings.HasSuffix(dst, ":80"): // a pool's probe
			_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
		default:
			n.note(name + " to " + dst)
			_, _ = io.Copy(c, c)
		}
	})
	return "socks://" + l.Addr().String() + "#" + name
}

// acceptSOCKS takes one CONNECT and returns its destination. It serves a UDP
// association itself: every datagram's destination goes to datagram, and the
// datagram back.
func acceptSOCKS(c net.Conn, datagram func(dst string)) (string, bool) {
	b := make([]byte, 262)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return "", false
	}
	_, _ = io.ReadFull(c, b[:b[1]])
	_, _ = c.Write([]byte{5, 0})
	if _, err := io.ReadFull(c, b[:4]); err != nil {
		return "", false
	}
	if b[1] == 3 {
		relay, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return "", false
		}
		defer relay.Close()
		go echoSOCKSDatagrams(relay, datagram)
		port := relay.LocalAddr().(*net.UDPAddr).Port
		_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
		_, _ = io.Copy(io.Discard, c)
		return "", false
	}
	var host string
	switch b[3] {
	case 1:
		_, _ = io.ReadFull(c, b[:4])
		host = net.IP(b[:4]).String()
	case 3:
		_, _ = io.ReadFull(c, b[:1])
		length := int(b[0])
		_, _ = io.ReadFull(c, b[:length])
		host = string(b[:length])
	case 4:
		_, _ = io.ReadFull(c, b[:16])
		host = net.IP(b[:16]).String()
	}
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return "", false
	}
	port := int(b[0])<<8 | int(b[1])
	_, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	return net.JoinHostPort(host, strconv.Itoa(port)), err == nil
}

func echoSOCKSDatagrams(relay net.PacketConn, datagram func(dst string)) {
	b := make([]byte, 2048)
	for {
		size, from, err := relay.ReadFrom(b)
		if err != nil {
			return
		}
		switch header := b[:size]; {
		case size > 10 && header[3] == 1:
			datagram(net.JoinHostPort(net.IP(header[4:8]).String(), strconv.Itoa(int(header[8])<<8|int(header[9]))))
		case size > 5 && header[3] == 3 && size > 7+int(header[4]):
			host, port := header[5:5+header[4]], header[5+header[4]:]
			datagram(net.JoinHostPort(string(host), strconv.Itoa(int(port[0])<<8|int(port[1]))))
		}
		_, _ = relay.WriteTo(b[:size], from)
	}
}

func (n *nameNet) serveDNS(c net.Conn, by string) {
	n.asking.Add(1)
	defer n.asking.Add(-1)
	stream := &D.Conn{Conn: c}
	for {
		query, err := stream.ReadMsg()
		if err != nil {
			return
		}
		q := query.Question[0]
		name := strings.TrimSuffix(q.Name, ".")
		asked := name
		if strings.HasSuffix(name, ".invalid") {
			asked = "x.invalid"
		}
		if q.Qtype == D.TypeTXT {
			asked += " TXT"
		}
		n.note(by + " asks " + asked)
		if n.silent.Load() || strings.HasSuffix(name, "dead.test") {
			continue
		}
		time.Sleep(n.delay)
		reply := new(D.Msg).SetReply(query)
		if q.Qtype == D.TypeA {
			for _, address := range n.answers[name] {
				reply.Answer = append(reply.Answer, &D.A{Hdr: D.RR_Header{Name: q.Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60}, A: net.ParseIP(address).To4()})
			}
		}
		if q.Qtype == D.TypeTXT {
			reply.Answer = append(reply.Answer, &D.TXT{Hdr: D.RR_Header{Name: q.Name, Rrtype: D.TypeTXT, Class: D.ClassINET, Ttl: 60}, Txt: []string{"record"}})
		}
		if stream.WriteMsg(reply) != nil {
			return
		}
	}
}

func (n *nameNet) note(what string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seen = append(n.seen, what)
}

func (n *nameNet) forget() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seen = nil
}

// left is what left the session once want of it did, and what followed within
// a moment more, each thing once.
func (n *nameNet) left(want int) []string {
	deadline := time.Now().Add(6 * time.Second)
	for {
		n.mu.Lock()
		got := slices.Clone(n.seen)
		n.mu.Unlock()
		if len(got) >= want || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	n.mu.Lock()
	defer n.mu.Unlock()
	got := slices.Clone(n.seen)
	slices.Sort(got)
	return slices.Compact(got)
}

// namedFlow is one site opened by its name and everything that leaves for it.
type namedFlow struct {
	site string
	want []string
}

// nameSession is a running session a site can be opened in by its name.
type nameSession interface {
	open(t *testing.T, site string) net.Conn
}

func requireNamedFlows(t *testing.T, n *nameNet, s nameSession, flows []namedFlow) {
	t.Helper()
	for _, flow := range flows {
		n.forget()
		conn := s.open(t, flow.site)
		got := n.left(len(flow.want))
		_ = conn.Close()
		want := slices.Clone(flow.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %s, want %s", flow.site, fmt.Sprintf("%q", got), fmt.Sprintf("%q", want))
		}
	}
}

// nameRoutesEngine starts a session of one engine around n.
type nameRoutesEngine func(t *testing.T, n *nameNet, prof routing.Profile, dns dnsconfig.Config, proxyMode bool) nameSession

// countryDirect sends the country direct by its addresses and one name by name.
func countryDirect(mode string) routing.Profile {
	return routing.Profile{
		Mode:           mode,
		LocalNetworks:  true,
		DomainStrategy: "ipifnonmatch",
		Tiers: []routing.Tier{{
			Block:  []string{"194.0.0.0/8"},
			Direct: []string{"domain:listed.test", "193.0.0.0/8", "192.168.0.0/16"},
			Proxy:  []string{"193.0.0.77"},
		}},
	}
}

func (n *nameNet) dns(mode string) dnsconfig.Config {
	return dnsconfig.Config{Mode: mode, Servers: []string{nameNetResolver}, DirectServers: []string{n.directResolver}}
}

// testNamesMeetAddressRules is what a session promises a site opened by its
// name, whichever engine runs it.
func testNamesMeetAddressRules(t *testing.T, start nameRoutesEngine) {
	exit := func(site string) string { return "exit to " + site + ":443" }
	home := "direct to 193.0.0.7:443"
	proxyAll := []namedFlow{
		{"home.test", []string{"exit asks home.test", home}},
		{"abroad.test", []string{"exit asks abroad.test", exit("abroad.test")}},
		{"mixed-1.test", []string{"exit asks mixed-1.test", home}},
		{"mixed-2.test", []string{"exit asks mixed-2.test", home}},
		{"mixed-3.test", []string{"exit asks mixed-3.test", home}},
		{"router.test", []string{"exit asks router.test", exit("router.test")}},
		{"rebound.test", []string{"exit asks rebound.test", exit("rebound.test")}},
		{"blocked.test", []string{"exit asks blocked.test"}},
		{"narrow.test", []string{"exit asks narrow.test", exit("narrow.test")}},
		{"nowhere.test", []string{"exit asks nowhere.test", exit("nowhere.test")}},
	}
	for _, how := range []struct {
		name, dns string
		proxyMode bool
	}{{"tunnel", dnsconfig.ModeFakeIP, false}, {"proxy", dnsconfig.ModeFakeIP, true}, {"proxy, fake-ip off", dnsconfig.ModeNormal, true}} {
		t.Run("proxy-all/"+how.name, func(t *testing.T) {
			n := newNameNet(t)
			s := start(t, n, countryDirect(routing.ModeProxyAll), n.dns(how.dns), how.proxyMode)
			requireNamedFlows(t, n, s, proxyAll)
		})
	}

	// The exit hears nothing of a name that goes direct there, and an address
	// rule through the exit takes a name now.
	t.Run("direct-all", func(t *testing.T) {
		n := newNameNet(t)
		prof := routing.Profile{Mode: routing.ModeDirectAll, DomainStrategy: "ipifnonmatch", Tiers: []routing.Tier{{Proxy: []string{"8.8.4.0/24"}, Block: []string{"194.0.0.0/8"}}}}
		s := start(t, n, prof, n.dns(dnsconfig.ModeFakeIP), false)
		requireNamedFlows(t, n, s, []namedFlow{
			{"home.test", []string{"direct asks home.test", home}},
			{"abroad.test", []string{"direct asks abroad.test", exit("abroad.test")}},
			{"blocked.test", []string{"direct asks blocked.test"}},
		})
	})

	unlisted := func(site string) []namedFlow { return []namedFlow{{site, []string{exit(site)}}} }
	t.Run("a resolver on the local network is asked nothing", func(t *testing.T) {
		n := newNameNet(t)
		dns := n.dns(dnsconfig.ModeFakeIP)
		dns.Servers = []string{n.directResolver}
		requireNamedFlows(t, n, start(t, n, countryDirect(routing.ModeProxyAll), dns, false), unlisted("home.test"))
	})
	t.Run("asis", func(t *testing.T) {
		n := newNameNet(t)
		prof := countryDirect(routing.ModeProxyAll)
		prof.DomainStrategy = "asis"
		requireNamedFlows(t, n, start(t, n, prof, n.dns(dnsconfig.ModeFakeIP), false), unlisted("home.test"))
	})
	t.Run("no rule by address", func(t *testing.T) {
		n := newNameNet(t)
		prof := countryDirect(routing.ModeProxyAll)
		prof.Tiers = []routing.Tier{{Direct: []string{"domain:listed.test"}}}
		requireNamedFlows(t, n, start(t, n, prof, n.dns(dnsconfig.ModeFakeIP), false), unlisted("home.test"))
	})
	t.Run("a pinned name", func(t *testing.T) {
		n := newNameNet(t)
		dns := n.dns(dnsconfig.ModeNormal)
		dns.Hosts = map[string][]string{"pinned.test": {"193.0.0.7"}}
		s := start(t, n, countryDirect(routing.ModeProxyAll), dns, true)
		requireNamedFlows(t, n, s, []namedFlow{{"pinned.test", []string{home}}})
	})

	// The narrower entry stands first, whichever address the answer has first.
	t.Run("two entries direct", func(t *testing.T) {
		n := newNameNet(t)
		prof := countryDirect(routing.ModeProxyAll)
		prof.Tiers[0].Direct = append(prof.Tiers[0].Direct, "8.8.4.4")
		s := start(t, n, prof, n.dns(dnsconfig.ModeFakeIP), false)
		requireNamedFlows(t, n, s, []namedFlow{{"two.test", []string{"exit asks two.test", "direct to 8.8.4.4:443"}}})
	})

	// With ECH a client's hello names the front of the site's provider.
	t.Run("a hello that names another site", func(t *testing.T) {
		n := newNameNet(t)
		s := start(t, n, countryDirect(routing.ModeProxyAll), n.dns(dnsconfig.ModeFakeIP), true)
		conn := s.open(t, "home.test")
		defer conn.Close()
		go func() { _ = tls.Client(conn, &tls.Config{ServerName: "another.test"}).Handshake() }()
		if got, want := n.left(2), []string{home, "exit asks home.test"}; !slices.Equal(got, want) {
			t.Errorf("%q, want %q", got, want)
		}
	})

	// A page can plant names nobody answers: the sites opened after them, and
	// after their lookups are given up, go where their addresses send them.
	t.Run("a name without an answer", func(t *testing.T) {
		n := newNameNet(t)
		n.delay = 100 * time.Millisecond
		s := start(t, n, countryDirect(routing.ModeProxyAll), n.dns(dnsconfig.ModeFakeIP), false)
		for _, site := range []string{"dead.test", "other.dead.test"} {
			defer s.open(t, site).Close()
		}
		time.Sleep(1900 * time.Millisecond)
		requireNamedFlows(t, n, s, []namedFlow{{"home.test", []string{"exit asks home.test", home}}})
		defer s.open(t, "third.dead.test").Close()
		time.Sleep(3 * time.Second) // the first two are given up by mihomo meanwhile
		requireNamedFlows(t, n, s, []namedFlow{{"another.test", []string{"exit asks another.test", "direct to 193.0.0.8:443"}}})
	})

	t.Run("a named server", func(t *testing.T) {
		n := newNameNet(t)
		prof := countryDirect(routing.ModeProxyAll)
		prof.Targets = &routing.Targets{Version: 1, Servers: []routing.TargetServer{{ID: "b", Link: n.server(t, "named")}}}
		prof.Tiers = append(prof.Tiers, routing.Tier{Routes: []routing.Route{{To: "b", Match: []string{"8.8.4.0/24"}}}})
		requireNamedFlows(t, n, start(t, n, prof, n.dns(dnsconfig.ModeFakeIP), false), []namedFlow{
			{"abroad.test", []string{"exit asks abroad.test", "named to abroad.test:443"}},
			// Its rule stands after the country's.
			{"mixed-2.test", []string{"exit asks mixed-2.test", home}},
		})
	})

	// The flow is shown by its name, though it was dialed at an address.
	t.Run("the inspector", func(t *testing.T) {
		n := newNameNet(t)
		s := start(t, n, countryDirect(routing.ModeProxyAll), n.dns(dnsconfig.ModeFakeIP), false)
		replaceController(t, &CoreController{})
		records := make(chan conninspect.Record, 64)
		setStatusSink(func(code int32, message string) {
			var record conninspect.Record
			if code == ConnEvent && json.Unmarshal([]byte(message), &record) == nil {
				records <- record
			}
		})
		t.Cleanup(func() { setStatusSink(nil) })
		applyConnInspector(true)
		t.Cleanup(func() { applyConnInspector(false) })
		conn := s.open(t, "home.test")
		defer conn.Close()
		for deadline := time.After(5 * time.Second); ; {
			select {
			case record := <-records:
				if record.Port != "443" {
					continue
				}
				if record.Host != "home.test" || !strings.Contains(strings.ToLower(record.Outbound), "direct") {
					t.Fatalf("recorded as %+v", record)
				}
				if record.Engine == "mihomo" && record.Rule != "IPCIDR 193.0.0.0/8" {
					t.Errorf("rule %q, want the one that took the address", record.Rule)
				}
				return
			case <-deadline:
				t.Fatal("no record of the flow")
			}
		}
	})

	t.Run("a silent resolver", func(t *testing.T) {
		n := newNameNet(t)
		n.silent.Store(true)
		dns := n.dns(dnsconfig.ModeFakeIP)
		dns.Servers = append(dns.Servers, "tcp://8.8.8.8:53")
		s := start(t, n, countryDirect(routing.ModeProxyAll), dns, false)
		opens := func(site, leaves string) time.Duration {
			t.Helper()
			n.forget()
			conn := s.open(t, site)
			defer conn.Close()
			for asked := time.Now(); time.Since(asked) < 8*time.Second; time.Sleep(time.Millisecond) {
				n.mu.Lock()
				left := slices.Contains(n.seen, leaves)
				n.mu.Unlock()
				if left {
					return time.Since(asked)
				}
			}
			t.Fatalf("%s never left as %q", site, leaves)
			return 0
		}
		// The sniffer waits 200 ms for bytes the test's flows never send, on xray.
		const sniffing = 250 * time.Millisecond
		if took := opens("home.test", exit("home.test")); took > nameLookupLimit+sniffing+150*time.Millisecond {
			t.Errorf("the first name waited %s", took)
		}
		for _, site := range []string{"mixed-1.test", "mixed-2.test"} {
			if took := opens(site, exit(site)); took > sniffing+100*time.Millisecond {
				t.Errorf("%s, opened after it, waited %s", site, took)
			}
		}
		n.silent.Store(false)
		for began := time.Now(); ; {
			conn := s.open(t, "answered.test")
			time.Sleep(sniffing + 100*time.Millisecond)
			_ = conn.Close()
			n.mu.Lock()
			back := slices.Contains(n.seen, "direct to 193.0.0.9:443")
			n.mu.Unlock()
			if back {
				break
			}
			if time.Since(began) > 10*time.Second {
				t.Fatal("ten seconds after the resolver answered, a name still does not meet its address")
			}
		}
	})
}

// tcpSink takes connections and what they bring, and says nothing.
func tcpSink(t *testing.T) net.Addr {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go acceptEach(l, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	return l.Addr()
}
