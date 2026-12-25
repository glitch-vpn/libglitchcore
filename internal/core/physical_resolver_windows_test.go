package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestPhysicalDNSUsesOnlySelectedServersAndRetriesTruncatedUDP(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.53")}
	var seen []string
	ips, err := queryWith(t, context.Background(), "first-hop.example", dns.TypeA, physicalDNS{index: 19, servers: servers}.nameServers(),
		func(_ context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error) {
			seen = append(seen, server.network+" "+server.address)
			if len(query.Question) != 1 || query.Question[0].Name != "first-hop.example." || query.Question[0].Qtype != dns.TypeA {
				t.Fatalf("query = %v", query.Question)
			}
			response := new(dns.Msg).SetReply(query)
			switch server.network {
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
	if _, err := queryWith(t, context.Background(), "first-hop.example", dns.TypeA, nil,
		func(context.Context, nameServer, *dns.Msg) (*dns.Msg, error) {
			t.Fatal("lookup attempted with no physical DNS servers")
			return nil, nil
		}); err == nil {
		t.Fatal("expected missing DNS server error")
	}
}

// aComputerWithDNS gives the physical interface these DNS servers.
func aComputerWithDNS(t *testing.T, servers ...string) {
	t.Helper()
	machine := physicalDNS{index: 19}
	for _, server := range servers {
		machine.servers = append(machine.servers, netip.MustParseAddr(server))
	}
	read := readPhysicalDNS
	readPhysicalDNS = func() (physicalDNS, error) { return machine, nil }
	t.Cleanup(func() { readPhysicalDNS = read })
}

func TestASocketBoundToTheInterfaceReachesADNSOnTheComputer(t *testing.T) {
	_, err := physicalDefault()
	if err != nil {
		t.Skipf("no default route on this machine: %v", err)
	}
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		_ = w.WriteMsg(answerWith(query, dns.RcodeSuccess, "192.168.1.7"))
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer conn.Close()
	target := nameServer{network: "udp4", address: conn.LocalAddr().String()}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	answer, err := exchangeOutside(ctx, target, new(dns.Msg).SetQuestion("server.test.", dns.TypeA))
	if err != nil || len(answer.Answer) != 1 {
		t.Fatalf("answer = %v, %v", answer, err)
	}
}

// Every DNS server of the interface is heard in its order, one on the computer
// or at an address of its own among them, and one that failed ends no lookup.
func TestPhysicalLookup_WhoIsAsked(t *testing.T) {
	const own, router, home = "udp4 127.0.0.1:53", "udp4 192.0.2.53:53", "192.168.1.7"
	for _, test := range []struct {
		name    string
		servers []string
		rcode   map[string]int // of the servers that give no address
		want    []string
		address string
		err     error
	}{
		{"one of the network's", []string{"192.0.2.53"}, nil, []string{router}, home, nil},
		{"the computer's own first", []string{"127.0.0.1", "192.0.2.53"}, nil, []string{own}, home, nil},
		{"the computer's own cut off", []string{"127.0.0.1", "192.0.2.53"}, map[string]int{own: dns.RcodeServerFailure}, []string{own, router}, home, nil},
		{"the computer's own alone", []string{"127.0.0.1"}, nil, []string{own}, home, nil},
		{"the computer's own names a server on it", []string{"127.0.0.1", "192.0.2.53"}, map[string]int{own: -1}, []string{own}, "127.0.0.1", nil},
		{"alone and cut off", []string{"127.0.0.1"}, map[string]int{own: dns.RcodeServerFailure}, []string{own}, "", errNameRefused},
		{"Windows' stand-ins for no IPv6 DNS", []string{"127.0.0.1", "fec0:0:0:ffff::1"}, map[string]int{own: dns.RcodeNameError}, []string{own}, "", errNameRefused},
		{"none at all", nil, nil, nil, "", errResolverSilent},
	} {
		t.Run(test.name, func(t *testing.T) {
			var asked []string
			aComputerWithDNS(t, test.servers...)
			replaceDNS(t, func(_ context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error) {
				asked = append(asked, server.network+" "+server.address)
				if rcode, fails := test.rcode[asked[len(asked)-1]]; fails {
					if rcode < 0 {
						return answerWith(query, dns.RcodeSuccess, "127.0.0.1"), nil
					}
					return answerWith(query, rcode, ""), nil
				}
				return answerWith(query, dns.RcodeSuccess, home), nil
			})
			ips, err := lookupPhysical(t.Context(), "server.test", dns.TypeA)
			if !errors.Is(err, test.err) || !slices.Equal(asked, test.want) || test.address != "" && (len(ips) != 1 || ips[0].String() != test.address) {
				t.Fatalf("lookup = %v, %v, asked %q, want %q", ips, err, asked, test.want)
			}
		})
	}
}

// systemResolverCutOff says whether Windows' own lookup would leave the machine
// as it should.
func systemResolverCutOff(t *testing.T, cutOff bool) {
	t.Helper()
	stands := tunnelStands
	tunnelStands = func() bool { return cutOff }
	t.Cleanup(func() { tunnelStands = stands })
}
