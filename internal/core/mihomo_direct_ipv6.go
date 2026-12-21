//go:build !no_mihomo

package core

import (
	"context"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/sniffer"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// Normal DNS has no reverse mapping in mihomo. Remember the routes of AAAA
// answers to app queries before a TCP handshake makes sniffing possible.
type mihomoIPv6AnswerObserver struct {
	resolver.Service
	answers *directIPv6Answers
	rules   []C.Rule
}

func (r *mihomoRun) observeIPv6Answers() {
	if resolver.DefaultService != nil && r.directIPv6AnswerLookup() != nil {
		resolver.DefaultService = mihomoIPv6AnswerObserver{resolver.DefaultService, &r.ipv6Answers, r.config.Rules}
	}
}

func (r *mihomoRun) directIPv6AnswerLookup() func(netip.AddrPort) (bool, bool) {
	sniff := r.config.Sniffer
	if (r.inbound.Tun == nil && !r.inbound.Bridge) ||
		r.config.DNS == nil || r.config.DNS.EnhancedMode != C.DNSNormal ||
		sniff == nil || !sniff.Enable || !sniff.ParsePureIp || len(routing.ProcessRules(r.session.opts.routing)) != 0 {
		return nil
	}
	tls, hasTLS := sniff.Sniffers[sniffer.TLS]
	http, hasHTTP := sniff.Sniffers[sniffer.HTTP]
	return func(destination netip.AddrPort) (bool, bool) {
		port := destination.Port()
		if !(hasTLS && tls.Ports.Check(port) || hasHTTP && http.Ports.Check(port)) {
			return false, false
		}
		return r.ipv6Answers.lookup(destination)
	}
}

func (o mihomoIPv6AnswerObserver) ServeMsg(ctx context.Context, query *D.Msg) (*D.Msg, error) {
	reply, err := o.Service.ServeMsg(ctx, query)
	if err != nil || reply == nil || reply.Rcode != D.RcodeSuccess || len(query.Question) != 1 || query.Question[0].Qtype != D.TypeAAAA {
		return reply, err
	}
	host := strings.TrimSuffix(strings.ToLower(query.Question[0].Name), ".")
	for _, rr := range reply.Answer {
		if aaaa, ok := rr.(*D.AAAA); ok {
			if addr, ok := netip.AddrFromSlice(aaaa.AAAA); ok {
				o.answers.record(addr, aaaa.Hdr.Ttl, o.routesDirect(host, addr))
			}
		}
	}
	return reply, nil
}

func (o mihomoIPv6AnswerObserver) routesDirect(host string, addr netip.Addr) bool {
	metadata := C.Metadata{NetWork: C.TCP, Type: C.TUN, DstIP: addr}
	// A literal's explicit rule takes precedence as evidence for the SYN.
	if route := o.route(&metadata); route != "" && route != "DIRECT" {
		return false
	}
	metadata.SniffHost = host
	return o.route(&metadata) == "DIRECT"
}

func (o mihomoIPv6AnswerObserver) route(metadata *C.Metadata) string {
	helper := C.RuleMatchHelper{FindProcess: func() {}, ResolveIP: func() {}}
	for _, rule := range o.rules {
		if matched, target := rule.Match(metadata, helper); matched {
			// The UDP guard also reports MATCH, but never matches a TCP SYN.
			// Ignore the catch-all when checking explicit address rules.
			if metadata.SniffHost == "" && rule.RuleType() == C.MATCH {
				return ""
			}
			return target
		}
	}
	return ""
}
