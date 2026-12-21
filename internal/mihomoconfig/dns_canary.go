//go:build !no_mihomo

package mihomoconfig

import (
	"context"
	"strings"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// DNSCanary answers before mihomo's hosts, fake-IP and nameserver policy
// middleware. The nameserver policy cannot override all of those stages.
type DNSCanary struct{ resolver.Service }

func (s DNSCanary) ServeMsg(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	if !query.Response && len(query.Question) == 1 &&
		strings.EqualFold(query.Question[0].Name, dnsconfig.FirefoxCanary+".") {
		reply := new(dns.Msg).SetRcode(query, dns.RcodeNameError)
		reply.RecursionAvailable = true
		return reply, nil
	}
	return s.Service.ServeMsg(ctx, query)
}
