//go:build !no_mihomo

package mihomoconfig

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

type canaryTestService struct{ calls int }

func (s *canaryTestService) ServeMsg(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
	s.calls++
	return new(dns.Msg).SetReply(query), nil
}

func TestDNSCanary(t *testing.T) {
	next := new(canaryTestService)
	service := DNSCanary{Service: next}
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
		query := new(dns.Msg).SetQuestion(strings.ToUpper(dnsconfig.FirefoxCanary)+".", qtype)
		reply, err := service.ServeMsg(t.Context(), query)
		if err != nil || reply.Rcode != dns.RcodeNameError || len(reply.Answer) != 0 ||
			reply.Id != query.Id || len(reply.Question) != 1 || reply.Question[0] != query.Question[0] {
			t.Fatalf("canary %s returned %v, %v", dns.Type(qtype), reply, err)
		}
	}
	if next.calls != 0 {
		t.Fatalf("canary reached the resolver %d times", next.calls)
	}
	query := new(dns.Msg).SetQuestion("sub."+dnsconfig.FirefoxCanary+".", dns.TypeA)
	reply, err := service.ServeMsg(t.Context(), query)
	if err != nil || reply.Rcode != dns.RcodeSuccess || next.calls != 1 {
		t.Fatalf("subdomain returned %v, %v with %d resolver calls", reply, err, next.calls)
	}
}
