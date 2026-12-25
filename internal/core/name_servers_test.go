package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/miekg/dns"
)

type dnsExchange = func(ctx context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error)

// replaceDNS takes the place of every DNS server a lookup of the core's own asks.
func replaceDNS(t *testing.T, exchange dnsExchange) {
	t.Helper()
	real := exchangeOutside
	exchangeOutside = exchange
	t.Cleanup(func() { exchangeOutside = real })
}

func queryWith(t *testing.T, ctx context.Context, host string, record uint16, servers []nameServer, exchange dnsExchange) ([]net.IP, error) {
	t.Helper()
	replaceDNS(t, exchange)
	return queryNameServers(ctx, host, record, servers)
}

func plainServers(addresses ...netip.Addr) (servers []nameServer) {
	for _, address := range addresses {
		servers = append(servers, plainNameServer("udp", netip.AddrPortFrom(address, 53)))
	}
	return servers
}

func answerWith(query *dns.Msg, rcode int, address string) *dns.Msg {
	response := new(dns.Msg).SetReply(query)
	response.Rcode = rcode
	header := dns.RR_Header{Name: query.Question[0].Name, Rrtype: query.Question[0].Qtype, Class: dns.ClassINET, Ttl: 300}
	switch ip := net.ParseIP(address); {
	case ip == nil:
	case query.Question[0].Qtype == dns.TypeA && ip.To4() != nil:
		response.Answer = []dns.RR{&dns.A{Hdr: header, A: ip}}
	case query.Question[0].Qtype == dns.TypeAAAA && ip.To4() == nil:
		response.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: ip}}
	}
	return response
}

func TestNameServers_AskAgainWhenAQuestionIsLost(t *testing.T) {
	first, second := netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")
	tests := []struct {
		name     string
		servers  []netip.Addr
		lost     map[string]int // questions each server loses before it answers
		refuses  string         // a server that answers that the name does not exist
		want     []string
		resolves bool
		within   time.Duration
	}{
		{"one server loses the first question", []netip.Addr{first}, map[string]int{first.String(): 1}, "",
			[]string{"192.0.2.53:53", "192.0.2.53:53"}, true, time.Second},
		{"one server loses two questions", []netip.Addr{first}, map[string]int{first.String(): 2}, "",
			[]string{"192.0.2.53:53", "192.0.2.53:53", "192.0.2.53:53"}, true, 2 * time.Second},
		{"the second server is asked before the first again", []netip.Addr{first, second}, map[string]int{first.String(): 9}, "",
			[]string{"192.0.2.53:53", "192.0.2.54:53"}, true, time.Second},
		{"a server that answered is not asked again", []netip.Addr{first, second}, map[string]int{second.String(): 1}, first.String(),
			[]string{"192.0.2.53:53", "192.0.2.54:53", "192.0.2.54:53"}, true, time.Second},
		{"a refusal ends the lookup", []netip.Addr{first}, nil, first.String(),
			[]string{"192.0.2.53:53"}, false, 0},
		{"silence ends with the caller's deadline", []netip.Addr{first}, map[string]int{first.String(): 9}, "",
			[]string{"192.0.2.53:53", "192.0.2.53:53", "192.0.2.53:53"}, false, 3 * time.Second},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				asked := map[string]int{}
				var seen []string
				started := time.Now()
				ips, err := queryWith(t, ctx, "first-hop.example", dns.TypeA, plainServers(test.servers...),
					func(ctx context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error) {
						seen = append(seen, server.address)
						address := netip.MustParseAddrPort(server.address).Addr().String()
						asked[address]++
						if asked[address] <= test.lost[address] {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						response := new(dns.Msg).SetReply(query)
						if address == test.refuses {
							response.Rcode = dns.RcodeNameError
							return response, nil
						}
						response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "first-hop.example."}, A: net.ParseIP("203.0.113.2")}}
						return response, nil
					})
				if (err == nil) != test.resolves || (len(ips) == 1) != test.resolves {
					t.Errorf("lookup = %v, %v", ips, err)
				}
				if !slices.Equal(seen, test.want) {
					t.Errorf("asked %v, want %v", seen, test.want)
				}
				if took := time.Since(started); took > test.within {
					t.Errorf("took %v, want at most %v", took, test.within)
				}
			})
		})
	}
}

// A server slower than the first wait is heard by a later, longer one.
func TestNameServers_ASlowOneIsHeard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		asked := 0
		ips, err := queryWith(t, ctx, "first-hop.example", dns.TypeA, plainServers(netip.MustParseAddr("192.0.2.53")),
			func(ctx context.Context, _ nameServer, query *dns.Msg) (*dns.Msg, error) {
				asked++
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(700 * time.Millisecond):
				}
				response := new(dns.Msg).SetReply(query)
				response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "first-hop.example."}, A: net.ParseIP("203.0.113.2")}}
				return response, nil
			})
		if err != nil || len(ips) != 1 || asked != 2 {
			t.Fatalf("lookup = %v, %v after %d questions, want one address after 2", ips, err, asked)
		}
	})
}

func TestNameServers_SaysWhenNoneAnswered(t *testing.T) {
	first, second := netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")
	for _, test := range []struct {
		name    string
		refuses string
		silent  bool
	}{
		{"every server silent", "", true},
		{"one server refused the name", "192.0.2.54:53", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// No deadline of the caller's: the lookup has one of its own.
				_, err := queryWith(t, t.Context(), "first-hop.example", dns.TypeA, plainServers(first, second),
					func(ctx context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error) {
						if server.address == test.refuses {
							response := new(dns.Msg).SetReply(query)
							response.Rcode = dns.RcodeNameError
							return response, nil
						}
						<-ctx.Done()
						return nil, ctx.Err()
					})
				if err == nil || errors.Is(err, errResolverSilent) != test.silent {
					t.Fatalf("err = %v, want silent %v", err, test.silent)
				}
			})
		})
	}
}

func TestNameServers_ARefusingSocketIsNotAskedInATightLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		asked := 0
		_, err := queryWith(t, ctx, "first-hop.example", dns.TypeA, plainServers(netip.MustParseAddr("192.0.2.53")),
			func(context.Context, nameServer, *dns.Msg) (*dns.Msg, error) {
				asked++
				return nil, errors.New("port unreachable")
			})
		if err == nil || asked != 3 {
			t.Fatalf("asked %d times, err %v", asked, err)
		}
	})
}

func TestDNSExchangeEndsWithItsCaller(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		_, _, _ = silent.ReadFrom(make([]byte, 512))
		cancel()
	}()
	began := time.Now()
	conn, err := net.Dial("udp4", silent.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exchangeDNS(ctx, conn, new(dns.Msg).SetQuestion("panel.test.", dns.TypeA)); err == nil {
		t.Fatal("a silent server answered")
	}
	if passed := time.Since(began); passed > time.Second {
		t.Fatalf("the exchange held on for %s", passed)
	}
}

// aDNSOverHTTPSServer answers as reply says, with the certificate of
// example.com and 127.0.0.1, which the core trusts for the test.
func aDNSOverHTTPSServer(t *testing.T, reply func(w http.ResponseWriter, query *dns.Msg)) (server nameServer, connections *atomic.Int32) {
	t.Helper()
	connections = new(atomic.Int32)
	listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		query := new(dns.Msg)
		if err := query.Unpack(body); err != nil || r.URL.Path != "/dns-query" || r.Host != "example.com" || r.UserAgent() != "" || query.Id != 0 {
			t.Errorf("asked %s%s as %q, id %d: %v", r.Host, r.URL.Path, r.UserAgent(), query.Id, err)
		}
		reply(w, query)
	}))
	listener.EnableHTTP2 = true
	listener.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	listener.StartTLS()
	roots := x509.NewCertPool()
	roots.AddCert(listener.Certificate())
	encryptedDNS.trust = &tls.Config{RootCAs: roots}
	t.Cleanup(func() {
		encryptedDNS.closeAll()
		encryptedDNS.trust = nil
		listener.Close()
	})
	return nameServer{network: "tcp4", address: listener.Listener.Addr().String(), url: "https://example.com/dns-query"}, connections
}

func writeDNS(w http.ResponseWriter, answer *dns.Msg) {
	w.Header().Set("Content-Type", dnsMessageType)
	packed, _ := answer.Pack()
	_, _ = w.Write(packed)
}

func TestDNSOverHTTPS_OneConnectionToTheAddressWhateverTheURLNames(t *testing.T) {
	needsTheWayOut(t)
	server, connections := aDNSOverHTTPSServer(t, func(w http.ResponseWriter, query *dns.Msg) {
		writeDNS(w, answerWith(query, dns.RcodeSuccess, "203.0.113.2"))
	})
	var names sync.WaitGroup
	for range 20 {
		names.Go(func() {
			answer, err := askNameServer(t.Context(), server, "server.test", dns.TypeA)
			if err != nil || len(answer.ips) != 1 || answer.life != 5*time.Minute {
				t.Errorf("answer = %v, %v", answer, err)
			}
		})
	}
	names.Wait()
	if !encryptedDNS.reached([]nameServer{server}) {
		t.Error("a connection that was taken is not known")
	}
	if connections.Load() != 1 {
		t.Errorf("20 names took %d connections", connections.Load())
	}
	encryptedDNS.closeAll()
	encryptedDNS.trust = nil
	if _, err := askNameServer(t.Context(), server, "server.test", dns.TypeA); !errors.Is(err, errResolverSilent) {
		t.Fatalf("an unknown certificate was trusted: %v", err)
	}
	if encryptedDNS.reached([]nameServer{server}) {
		t.Error("a server that failed counts as reached")
	}
}

func TestDNSOverHTTPS_RefusesWhatIsNoAnswerToItsQuestion(t *testing.T) {
	needsTheWayOut(t)
	for name, reply := range map[string]func(w http.ResponseWriter, query *dns.Msg){
		"another name": func(w http.ResponseWriter, _ *dns.Msg) {
			writeDNS(w, answerWith(new(dns.Msg).SetQuestion("other.test.", dns.TypeA), dns.RcodeSuccess, "203.0.113.2"))
		},
		"another record": func(w http.ResponseWriter, query *dns.Msg) {
			query.Question[0].Qtype = dns.TypeAAAA
			writeDNS(w, answerWith(query, dns.RcodeSuccess, ""))
		},
		"a question": func(w http.ResponseWriter, query *dns.Msg) { writeDNS(w, query) },
		"a portal's page": func(w http.ResponseWriter, query *dns.Msg) {
			w.Header().Set("Content-Type", "text/html")
			packed, _ := answerWith(query, dns.RcodeSuccess, "203.0.113.2").Pack()
			_, _ = w.Write(packed)
		},
		"an error": func(w http.ResponseWriter, _ *dns.Msg) { w.WriteHeader(http.StatusForbidden) },
		"an endless one": func(w http.ResponseWriter, _ *dns.Msg) {
			w.Header().Set("Content-Type", dnsMessageType)
			_, _ = w.Write(make([]byte, 1<<20))
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := aDNSOverHTTPSServer(t, reply)
			if answer, err := askNameServer(t.Context(), server, "server.test", dns.TypeA); !errors.Is(err, errResolverSilent) {
				t.Fatalf("answer = %v, %v", answer, err)
			}
		})
	}
}

func TestDNSOverHTTPS_EndsWithItsCaller(t *testing.T) {
	needsTheWayOut(t)
	asked, release := make(chan struct{}), make(chan struct{})
	server, _ := aDNSOverHTTPSServer(t, func(http.ResponseWriter, *dns.Msg) {
		close(asked)
		<-release
	})
	defer close(release)
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-asked
		cancel()
	}()
	began := time.Now()
	if _, err := askNameServer(ctx, server, "server.test", dns.TypeA); err == nil {
		t.Fatal("a silent server answered")
	}
	if passed := time.Since(began); passed > time.Second {
		t.Fatalf("the question held on for %s", passed)
	}
}

func needsTheWayOut(t *testing.T) {
	t.Helper()
	if _, err := outsideDialer(); err != nil {
		t.Skipf("no default route on this machine: %v", err)
	}
}

func TestSessionNameServers(t *testing.T) {
	deviceSays(t, func(_ context.Context, host string, record uint16) ([]net.IP, error) {
		if host == "found.test" && record == dns.TypeA {
			return []net.IP{net.IPv4(192, 0, 2, 5)}, nil
		}
		return nil, errNameRefused
	})
	replaceDNS(t, func(_ context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error) {
		if server != publicEncryptedResolvers[0] {
			t.Errorf("asked %v for a resolver's own name", server)
		}
		return answerWith(query, dns.RcodeSuccess, "192.0.2.6"), nil
	})
	var names serverNames
	defer names.forget()
	got, _ := names.sessionNameServers(t.Context(), dnsconfig.Config{
		Servers: []string{"192.0.2.1:5353", "2001:db8::53", "tcp://192.0.2.2", "tls://192.0.2.7", "https://192.0.2.3/dns-query", "https+local://dns.test:8443/q",
			"https://found.test/q", "tls://blocked.test", "tcp://found.test", "quic://192.0.2.8", "localhost"},
		Hosts: map[string][]string{"dns.test": {"192.0.2.4"}},
	})
	want := []nameServer{
		{network: "udp4", address: "192.0.2.1:5353"},
		{network: "udp6", address: "[2001:db8::53]:53"},
		{network: "tcp4", address: "192.0.2.2:53"},
		{network: "tcp4", address: "192.0.2.7:853", tlsName: "192.0.2.7"},
		{network: "tcp4", address: "192.0.2.3:443", url: "https://192.0.2.3/dns-query"},
		{network: "tcp4", address: "192.0.2.4:8443", url: "https://dns.test:8443/q"},
		{network: "tcp4", address: "192.0.2.5:443", url: "https://found.test/q"},
		{network: "tcp4", address: "192.0.2.6:853", tlsName: "blocked.test"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("servers = %+v\nwant %+v", got, want)
	}
}
