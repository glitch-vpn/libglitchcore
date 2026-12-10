package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/miekg/dns"
)

func TestPhysicalDNSUsesOnlySelectedServersAndRetriesTruncatedUDP(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.53")}
	var seen []string
	ips, err := queryPhysicalIPv4(context.Background(), "first-hop.example", 19, servers,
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
	if _, err := queryPhysicalIPv4(context.Background(), "first-hop.example", 19, nil,
		func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
			t.Fatal("lookup attempted with no physical DNS servers")
			return nil, nil
		}); err == nil {
		t.Fatal("expected missing DNS server error")
	}
}
