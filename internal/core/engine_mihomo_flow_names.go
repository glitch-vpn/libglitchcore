//go:build !no_mihomo

package core

import (
	"context"
	"fmt"
	"slices"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
)

// findAddress gives a datagram flow that has only a name the address to send
// to. It asks the session's DNS servers through o, whichever rule chose o. An
// outbound of mihomo's asks the process-wide resolver for an address it is not
// given, and while a config is replaced that one asks in the open. WireGuard's
// asks inside its tunnel.
func (o *followedOutbound) findAddress(ctx context.Context, metadata *C.Metadata) error {
	if o.leaf != mihomoLeafServer || o.Type() == C.WireGuard || metadata.Resolved() {
		return nil
	}
	through := o.resolver()
	if through == nil { // mihomo would ask the system's instead
		return errSessionEnded
	}
	// As mihomo's outbounds choose, by a setting they do not show.
	find := resolver.ResolveIPWithResolver
	switch o.ipVersion {
	case C.IPv4Only:
		find = resolver.ResolveIPv4WithResolver
	case C.IPv6Only:
		find = resolver.ResolveIPv6WithResolver
	case C.IPv6Prefer:
		find = resolver.ResolveIPPrefer6WithResolver
	}
	address, err := find(ctx, metadata.Host, through)
	if err != nil {
		return fmt.Errorf("can't resolve ip: %w", err)
	}
	metadata.DstIP = address
	return nil
}

// resolver asks through o. It is nil once o dials no more.
func (o *followedOutbound) resolver() *dns.Resolver {
	o.namesMu.Lock()
	defer o.namesMu.Unlock()
	if o.names == nil && !o.ended() {
		servers := carriedServers(o.run.inbound)
		exit := &mihomoDNSExit{ProxyAdapter: o, run: o.run, config: o.config}
		for i := range servers {
			servers[i].ProxyName, servers[i].ProxyAdapter = exit.Name(), exit
		}
		d := o.config.DNS
		o.names = dns.NewResolver(dns.Config{
			Main: servers, Default: d.DefaultNameserver, IPv6: d.IPv6, IPv6Timeout: d.IPv6Timeout,
			CacheAlgorithm: d.CacheAlgorithm, CacheMaxSize: d.CacheMaxSize, Policy: refusalsOf(d.NameServerPolicy, servers),
		}).Resolver
	}
	return o.names
}

// carriedServers are the session's general DNS servers that can be asked
// through an outbound, or the default one where there is none.
func carriedServers(in mihomoconfig.Inbound) []dns.NameServer {
	parse := func(servers ...string) []dns.NameServer {
		parsed, err := dns.ParseNameServer(servers)
		if err != nil {
			panic(err) // the config was made of the same servers
		}
		return slices.DeleteFunc(parsed, asksBesideItsOutbound)
	}
	if servers := parse(mihomoconfig.OutboundResolvers(in)...); len(servers) > 0 {
		return servers
	}
	return parse(dnsconfig.DefaultResolver)
}

// asksBesideItsOutbound is true of a server that mihomo does not ask through
// the outbound it is given: the device's own servers, and another network's. An
// rcode asks nobody.
func asksBesideItsOutbound(server dns.NameServer) bool {
	return !slices.Contains([]string{"", "tcp", "tls", "https", "quic", "rcode"}, server.Net)
}

// refusalsOf is the policy with every name but the refused ones asked of
// servers. mihomo routes a socket's first datagram alone, so a blocked name that
// comes later on it is refused here or nowhere. The other names stay: one of
// them may lie under a refused suffix.
func refusalsOf(policy []dns.Policy, servers []dns.NameServer) []dns.Policy {
	refuses := func(p dns.Policy) bool {
		return !slices.ContainsFunc(p.NameServers, func(s dns.NameServer) bool { return s.Net != "rcode" })
	}
	if !slices.ContainsFunc(policy, refuses) {
		return nil
	}
	policy = slices.Clone(policy)
	for i := range policy {
		if !refuses(policy[i]) {
			policy[i].NameServers = servers
		}
	}
	return policy
}
