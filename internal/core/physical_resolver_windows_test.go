package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func TestPhysicalDNSUsesOnlySelectedServersAndRetriesTruncatedUDP(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.53")}
	var seen []string
	ips, err := queryPhysical(context.Background(), "first-hop.example", dns.TypeA, 19, servers,
		func(_ context.Context, transport, target string, query *dns.Msg) (*dns.Msg, error) {
			seen = append(seen, transport+" "+target)
			if len(query.Question) != 1 || query.Question[0].Name != "first-hop.example." || query.Question[0].Qtype != dns.TypeA {
				t.Fatalf("query = %v", query.Question)
			}
			response := new(dns.Msg).SetReply(query)
			switch transport {
			case "udp6":
				response.Truncated = true
			case "tcp6":
				return nil, errors.New("test timeout")
			case "udp4":
				response.Answer = []dns.RR{
					&dns.A{Hdr: dns.RR_Header{Name: "other.example."}, A: net.ParseIP("203.0.113.1")},
					&dns.CNAME{Hdr: dns.RR_Header{Name: "first-hop.example."}, Target: "edge.example."},
					&dns.A{Hdr: dns.RR_Header{Name: "edge.example."}, A: net.ParseIP("203.0.113.2")},
				}
			}
			return response, nil
		})
	want := []string{"udp6 [fe80::1%19]:53", "tcp6 [fe80::1%19]:53", "udp4 192.0.2.53:53"}
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.2" || !slices.Equal(seen, want) {
		t.Fatalf("lookup = %v, %v, requests %v", ips, err, seen)
	}
	if _, err := queryPhysical(context.Background(), "first-hop.example", dns.TypeA, 19, nil,
		func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
			t.Fatal("lookup attempted with no physical DNS servers")
			return nil, nil
		}); err == nil {
		t.Fatal("expected missing DNS server error")
	}
}

// The interface's servers are heard in their order, one on the computer itself
// among them.
func TestPhysicalDNSAsksTheComputersOwnServer(t *testing.T) {
	const own, router, home = "127.0.0.1:53", "192.0.2.53:53", "192.168.1.7"
	for _, test := range []struct {
		name    string
		servers []string
		ownCode int // -1 for silence
		want    []string
		address string
	}{
		{"first", []string{"127.0.0.1", "192.0.2.53"}, dns.RcodeSuccess, []string{own}, home},
		{"cut off from its upstream", []string{"127.0.0.1", "192.0.2.53"}, dns.RcodeServerFailure, []string{own, router}, home},
		{"silent", []string{"127.0.0.1", "192.0.2.53"}, -1, []string{own, router}, home},
		// Windows lists servers for IPv6 where an interface has none.
		{"alone and cut off", []string{"127.0.0.1", "fec0:0:0:ffff::1", "fec0:0:0:ffff::2"}, dns.RcodeServerFailure, []string{own}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var servers []netip.Addr
				for _, server := range test.servers {
					servers = append(servers, netip.MustParseAddr(server))
				}
				var asked []string
				ips, err := queryPhysical(t.Context(), "server.test", dns.TypeA, 19, servers,
					func(ctx context.Context, _, target string, query *dns.Msg) (*dns.Msg, error) {
						asked = append(asked, target)
						answer := new(dns.Msg).SetReply(query)
						if target == own && test.ownCode != dns.RcodeSuccess {
							if test.ownCode < 0 {
								<-ctx.Done()
								return nil, ctx.Err()
							}
							answer.Rcode = test.ownCode
							return answer, nil
						}
						answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "server.test."}, A: net.ParseIP(home)}}
						return answer, nil
					})
				if !slices.Equal(asked, test.want) || (err == nil) != (test.address != "") || err == nil && ips[0].String() != test.address {
					t.Fatalf("lookup = %v, %v, asked %q, want %q", ips, err, asked, test.want)
				}
			})
		})
	}
}

// The way out past the Kill switch, a socket bound to the physical interface,
// still reaches a DNS server on the computer.
func TestABoundSocketReachesADNSServerOnTheComputer(t *testing.T) {
	dialer, err := outsideDialer()
	if err != nil {
		t.Skipf("no default route on this machine: %v", err)
	}
	if dialer.Control == nil {
		t.Fatal("the socket is bound to no interface")
	}
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetReply(query))
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := dns.Client{Net: "udp4", Dialer: dialer}
	if _, err := exchangeDNS(ctx, &client, conn.LocalAddr().String(), new(dns.Msg).SetQuestion("server.test.", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
}

func TestPhysicalDNSAsksAgainWhenAQuestionIsLost(t *testing.T) {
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
				ips, err := queryPhysical(ctx, "first-hop.example", dns.TypeA, 19, test.servers,
					func(ctx context.Context, _, target string, query *dns.Msg) (*dns.Msg, error) {
						seen = append(seen, target)
						server := netip.MustParseAddrPort(target).Addr().String()
						asked[server]++
						if asked[server] <= test.lost[server] {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						response := new(dns.Msg).SetReply(query)
						if server == test.refuses {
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
func TestPhysicalDNSHearsASlowServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		asked := 0
		ips, err := queryPhysical(ctx, "first-hop.example", dns.TypeA, 19, []netip.Addr{netip.MustParseAddr("192.0.2.53")},
			func(ctx context.Context, _, _ string, query *dns.Msg) (*dns.Msg, error) {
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

func TestPhysicalDNSSaysWhenNoServerAnswered(t *testing.T) {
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
				_, err := queryPhysical(t.Context(), "first-hop.example", dns.TypeA, 19, []netip.Addr{first, second},
					func(ctx context.Context, _, target string, query *dns.Msg) (*dns.Msg, error) {
						if target == test.refuses {
							response := new(dns.Msg).SetReply(query)
							response.Rcode = dns.RcodeNameError
							return response, nil
						}
						<-ctx.Done()
						return nil, ctx.Err()
					})
				if errors.Is(err, errResolverSilent) != test.silent || errors.Is(err, errNotInAnswer) == test.silent {
					t.Fatalf("err = %v, want silent %v", err, test.silent)
				}
			})
		})
	}
}

func TestPhysicalDNSDoesNotAskARefusingSocketInATightLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		asked := 0
		_, err := queryPhysical(ctx, "first-hop.example", dns.TypeA, 19, []netip.Addr{netip.MustParseAddr("192.0.2.53")},
			func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
				asked++
				return nil, errors.New("port unreachable")
			})
		if err == nil || asked != 3 {
			t.Fatalf("asked %d times, err %v", asked, err)
		}
	})
}
