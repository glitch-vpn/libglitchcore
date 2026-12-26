package xrayconfig

import (
	"cmp"
	"encoding/json"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	mdns "github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

const (
	dnsOutboundTag = "dns-out"
	// Untagged, the module's own upstream queries hit the app :53 rule and get
	// fake IPs, so the direct path dials the fake pool (blackhole).
	dnsInternalTag = "dns-internal"
	// The direct resolvers' queries carry a tag of their own: nothing but the
	// server a query goes to tells a direct resolver's from the others'.
	dnsDirectTag = "dns-direct"

	// v4 pool: upper /16 of xray's default 198.18.0.0/15, clear of the Windows
	// TUN's own 198.18.0.1. The v6 pool is mandatory even on a v4-only TUN -
	// without it AAAA falls through to a real resolver and native IPv6 leaks
	// around the tunnel. Both are apart from mihomo's (mihomoconfig).
	fakeIPv4Pool   = "198.19.0.0/16"
	fakeIPv6Pool   = "fc00::/18"
	fakeIPPoolSize = 65535

	// Both engines' IPv6 pools: an address mihomo gave out is looked up too.
	fakeIPv6Pools = "fc00::/17"
)

// ApplyDNS reads the routing profile only to place DirectServers (normal mode
// scopes them by domain rules; fake-ip orders them by what the module looks
// up); it never emits routing rules from it.
func ApplyDNS(cfg *xrayConf.Config, dns dnsconfig.Config, prof RoutingProfile) {
	if dns.FakeIP() {
		applyFakeDNS(cfg, dns, prof)
		return
	}
	applyPlainDNS(cfg, dns, prof)
}

// DisableIPv6 -> UseIPv4: only A records are resolved/answered, so the app
// never receives a v6 address (stronger than routing-blocking v6 flows).
func queryStrategy(dns dnsconfig.Config) string {
	if dns.DisableIPv6 {
		return "UseIPv4"
	}
	return ""
}

func applyPlainDNS(cfg *xrayConf.Config, dns dnsconfig.Config, prof RoutingProfile) {
	servers := dns.NormalizedServers("")
	direct := directNameServers(dns)
	hosts := hostsWrapper(dns.NormalizedHosts())
	// A DNS module with no server asks the system's, for the router too.
	routerAsksSystem := (hosts != nil || dns.DisableIPv6) && routerResolves(prof) && prof.ResolvedMode() != ModeDirectAll
	general, proxied := generalNameServers(servers, len(servers) > 0 || len(direct) > 0 || routerAsksSystem || sendsDatagramsAside(cfg))
	// No fakedns here to fall through, so the split is expressed with
	// per-server domain scopes. A proxy-scoped copy of the general list goes
	// first: scopes are flat while routing is tiered, so a name an earlier
	// tier proxies (vk.ru under a later domain:ru direct rule) must not be
	// pinned to the direct resolver. The unscoped general list stays last, so
	// an unreachable direct resolver degrades to it instead of making the
	// name unresolvable.
	nsList := proxied
	switch {
	case prof.ResolvedMode() == ModeDirectAll:
		// Catch-all is direct: the direct resolvers answer by default, the
		// general ones behind them, and both leave direct.
		proxyScoped := scopedCopies(proxied, tierDomains(prof, routing.TargetProxy))
		nsList = append(append(proxyScoped, direct...), taggedCopies(general, dnsDirectTag)...)
	case len(direct) == 0:
	default:
		if domains := tierDomains(prof, routing.TargetDirect); len(domains) > 0 {
			proxyScoped := scopedCopies(proxied, tierDomains(prof, routing.TargetProxy))
			nsList = append(append(proxyScoped, scopedCopies(direct, domains)...), proxied...)
		} else {
			logfmt.Warnf("[Xray][DNS] directServers ignored in normal mode: no direct domain rules to scope them to")
		}
	}
	warnDefaultResolver(general, nsList)
	if len(nsList) == 0 && hosts == nil {
		if dns.DisableIPv6 {
			// No servers configured but AAAA must still be suppressed for xray's
			// internal resolution (freedom UseIP).
			cfg.DNSConfig = &xrayConf.DNSConfig{QueryStrategy: "UseIPv4"}
		}
		return
	}
	cfg.DNSConfig = &xrayConf.DNSConfig{Servers: nsList, Hosts: hosts, QueryStrategy: queryStrategy(dns), Tag: dnsInternalTag}
	if len(nsList) == 0 {
		return
	}
	interceptAppQueries(cfg, dns, prof)
	routeModuleQueries(cfg, cfg.DNSConfig.Servers)
}

func directNameServers(dns dnsconfig.Config) []*xrayConf.NameServerConfig {
	return taggedCopies(plainNameServers(dns.NormalizedDirectServers()), dnsDirectTag)
}

func taggedCopies(list []*xrayConf.NameServerConfig, tag string) []*xrayConf.NameServerConfig {
	out := make([]*xrayConf.NameServerConfig, 0, len(list))
	for _, ns := range list {
		tagged := *ns
		tagged.Tag = tag
		out = append(out, &tagged)
	}
	return out
}

// routeModuleQueries sends the resolvers' queries where their tags say, ahead
// of the tiers: a tier holding a resolver's address would otherwise route the
// query by it. The direct resolvers' go out of the direct outbound; the others
// through the proxy - the balancer, or the first server - except to a
// resolver on the local networks, which only the direct outbound reaches.
// Without a direct outbound nothing is direct, and every query goes through
// the proxy.
func routeModuleQueries(cfg *xrayConf.Config, servers []*xrayConf.NameServerConfig) {
	var rules []json.RawMessage
	if hasOutbound(cfg, directTag) {
		if slices.ContainsFunc(servers, func(ns *xrayConf.NameServerConfig) bool { return ns.Tag == dnsDirectTag }) {
			rules = append(rules, fieldRule{InboundTag: []string{dnsDirectTag}, OutboundTag: directTag}.raw())
		}
		rules = append(rules, fieldRule{InboundTag: []string{dnsInternalTag}, IP: routing.LocalNetworkCIDRs, OutboundTag: directTag}.raw())
	}
	if sendsDatagramsAside(cfg) {
		askOverTCP(servers)
	}
	through := fieldRule{InboundTag: []string{dnsInternalTag}}
	switch {
	case slices.ContainsFunc(cfg.RouterConfig.Balancers, func(b *xrayConf.BalancingRule) bool { return b.Tag == balancerTag }):
		through.BalancerTag = balancerTag
	case len(cfg.OutboundConfigs) > 0:
		through.OutboundTag = cfg.OutboundConfigs[0].Tag
	}
	if through.BalancerTag != "" || through.OutboundTag != "" {
		rules = append(rules, through.raw())
	}
	cfg.RouterConfig.RuleList = append(rules, cfg.RouterConfig.RuleList...)
}

// TunnelNames is the DNS module for the names a WireGuard outbound has this side
// look up, nil without such an outbound: the general resolvers, asked through
// the proxy. The session's own module cannot tell those lookups from the ones
// freedom makes to dial direct. It is called after ApplyDNS.
func TunnelNames(cfg *xrayConf.Config, dns dnsconfig.Config) *xrayConf.DNSConfig {
	if !slices.ContainsFunc(cfg.OutboundConfigs, func(ob xrayConf.OutboundDetourConfig) bool { return ob.TargetStrategy != "" }) {
		return nil
	}
	general, servers := generalNameServers(dns.NormalizedServers(dnsconfig.DefaultResolver), true)
	warnDefaultResolver(general, servers)
	// A pool's query may leave by a tunnel with IPv6 alone or by a server without it.
	bothFamilies := slices.ContainsFunc(servers, func(ns *xrayConf.NameServerConfig) bool {
		return ns.Port == 0 && ns.Address.String() == dnsconfig.DefaultResolver
	}) && slices.ContainsFunc(cfg.OutboundConfigs, func(ob xrayConf.OutboundDetourConfig) bool { return ob.TargetStrategy == onlyIPv6 })
	if bothFamilies {
		servers = append(servers, plainNameServers([]string{dnsconfig.DefaultResolverIPv6})...)
	}
	if cfg.DNSConfig == nil || len(cfg.DNSConfig.Servers) == 0 {
		routeModuleQueries(cfg, servers) // ApplyDNS had no queries to route
	} else if sendsDatagramsAside(cfg) {
		askOverTCP(servers)
	}
	return &xrayConf.DNSConfig{
		Servers:             servers,
		Hosts:               hostsWrapper(dns.NormalizedHosts()),
		QueryStrategy:       queryStrategy(dns),
		EnableParallelQuery: bothFamilies,
		Tag:                 dnsInternalTag,
	}
}

// IsResolverTag reports whether the inbound tag is that of a DNS module's own
// queries.
func IsResolverTag(tag string) bool { return tag == dnsInternalTag || tag == dnsDirectTag }

// sendsDatagramsAside: Shadowsocks sends UDP to the server's own port, beside
// the transport or the TLS of its link. Often only their web port is open to the
// world, behind a CDN or a web server, and a query over UDP gets no answer.
func sendsDatagramsAside(cfg *xrayConf.Config) bool {
	return slices.ContainsFunc(cfg.OutboundConfigs, func(ob xrayConf.OutboundDetourConfig) bool {
		stream := ob.StreamSetting
		return ob.Protocol == "shadowsocks" && stream != nil &&
			(stream.Security != "" || stream.Network != nil && *stream.Network != "tcp" && *stream.Network != "raw")
	})
}

// askOverTCP turns to TCP the plain resolvers whose queries the proxy carries.
func askOverTCP(servers []*xrayConf.NameServerConfig) {
	for _, ns := range servers {
		if ns.Tag != "" || !ns.Address.Family().IsIP() || onLocalNetwork(ns.Address.IP()) {
			continue
		}
		port := cmp.Or(ns.Port, 53)
		ns.Address = &xrayConf.Address{Address: xrayNet.ParseAddress("tcp://" + net.JoinHostPort(ns.Address.IP().String(), strconv.Itoa(int(port))))}
		ns.Port = 0
	}
}

func onLocalNetwork(ip net.IP) bool {
	return slices.ContainsFunc(routing.LocalNetworkCIDRs, func(cidr string) bool {
		_, network, err := net.ParseCIDR(cidr)
		return err == nil && network.Contains(ip)
	})
}

// routerResolves: the router's lookups ask the same resolvers freedom asks to
// dial a direct name.
func routerResolves(prof RoutingProfile) bool {
	strategy, _ := NormalizeDomainStrategy(prof.DomainStrategy)
	return strategy == strategyIPIfNonMatch || strategy == strategyIPOnDemand
}

// The DNS outbound writes forwarded queries to an in-process stream.
func interceptAppQueries(cfg *xrayConf.Config, dns dnsconfig.Config, prof RoutingProfile) {
	marker := recordDialMarker(dns, prof, cfg.DNSConfig.Hosts)
	addressTypes := "1"
	if dns.FakeIP() || dns.DisableIPv6 {
		addressTypes = "1,28"
	}
	canary := `{"action":"return","domain":["full:` + dnsconfig.FirefoxCanary + `"],"rCode":` + strconv.Itoa(mdns.RcodeNameError) + `}`
	dnsSettings := json.RawMessage(`{"network":"tcp","address":"127.0.0.1","port":53,"rules":[` + canary + `,{"action":"hijack","qType":"` + addressTypes + `"},{"action":"direct"}]}`)
	ensureOutbound(cfg, dnsOutboundTag, xrayConf.OutboundDetourConfig{
		Protocol:      "dns",
		Tag:           dnsOutboundTag,
		Settings:      &dnsSettings,
		StreamSetting: &xrayConf.StreamConfig{SocketSettings: &xrayConf.SocketConfig{Interface: marker}},
	})
	dnsRule := fieldRule{Port: "53", InboundTag: []string{AppTrafficTag, ProxyInboundTag, ForceProxyTag}, OutboundTag: dnsOutboundTag}
	if cfg.RouterConfig == nil {
		cfg.RouterConfig = &xrayConf.RouterConfig{}
	}
	cfg.RouterConfig.RuleList = append([]json.RawMessage{dnsRule.raw()}, cfg.RouterConfig.RuleList...)
}

func applyFakeDNS(cfg *xrayConf.Config, dns dnsconfig.Config, prof RoutingProfile) {
	pool := `[{"ipPool":"` + fakeIPv4Pool + `","poolSize":` + strconv.Itoa(fakeIPPoolSize) + `}` +
		`,{"ipPool":"` + fakeIPv6Pool + `","poolSize":` + strconv.Itoa(fakeIPPoolSize) + `}]`
	if dns.DisableIPv6 {
		// v4-only pool: fakedns then never answers AAAA, and with UseIPv4 the real
		// resolvers don't either - IPv6 is fully dark to the app.
		pool = `[{"ipPool":"` + fakeIPv4Pool + `","poolSize":` + strconv.Itoa(fakeIPPoolSize) + `}]`
	}
	var fd xrayConf.FakeDNSConfig
	if err := json.Unmarshal([]byte(pool), &fd); err != nil {
		logfmt.Warnf("[Xray][DNS] fake-ip pool build failed, falling back to plain DNS: %v", err)
		applyPlainDNS(cfg, dns, prof)
		return
	}
	cfg.FakeDNS = &fd

	// Real resolvers for freedom's direct path (FakeEnable=false, so it skips
	// the fake pool - no resolve loop), and for the filter exclusions and the
	// router's lookups, which travel through the proxy.
	real, proxied := generalNameServers(dns.NormalizedServers(dnsconfig.DefaultResolver), true)

	// Excluded domains resolve for real (kept off fake-ip): a real server matched
	// only to those domains, placed ahead of the fakedns server. SkipFallback is
	// what confines it to them - without it xray's fallback pass walks the list
	// in order and this copy answers *every* name, ahead of fakedns, which turns
	// fake-ip off wholesale.
	var servers []*xrayConf.NameServerConfig
	if exclude := domainMatchers(dns.NormalizedFilter()); len(exclude) > 0 {
		ns := *proxied[0]
		ns.Domains = exclude
		ns.SkipFallback = true
		servers = append(servers, &ns)
	}
	servers = append(servers, &xrayConf.NameServerConfig{
		Address: &xrayConf.Address{Address: xrayNet.ParseAddress("fakedns")},
	})
	// The module's own lookups skip fakedns (FakeEnable=false) and land on the
	// resolvers behind it whichever name they are for: a per-name scope would
	// take the name off the pool for the app too. So they leave direct where
	// the module looks up only to dial direct, and through the proxy where a
	// resolving router looks up proxied names, with the direct resolvers left
	// out (wiki/Bottlenecks.md, DNS).
	if routerResolves(prof) && prof.ResolvedMode() != ModeDirectAll {
		if len(dns.NormalizedDirectServers()) > 0 {
			logfmt.Warnf("[Xray][DNS] directServers ignored under %s: the router's lookups would carry proxied names direct", prof.DomainStrategy)
		}
		servers = append(servers, proxied...)
	} else {
		servers = append(append(servers, directNameServers(dns)...), taggedCopies(real, dnsDirectTag)...)
	}
	warnDefaultResolver(real, servers)
	cfg.DNSConfig = &xrayConf.DNSConfig{
		Servers:       servers,
		Hosts:         hostsWrapper(dns.NormalizedHosts()),
		QueryStrategy: queryStrategy(dns),
		Tag:           dnsInternalTag,
	}
	interceptAppQueries(cfg, dns, prof)
	routeModuleQueries(cfg, cfg.DNSConfig.Servers)
}

// scopedCopies restricts copies of the servers to domains; SkipFallback keeps
// them out of the rotation for every other name, and copying leaves the
// caller's unscoped entries usable elsewhere in the list.
func scopedCopies(list []*xrayConf.NameServerConfig, domains []string) []*xrayConf.NameServerConfig {
	if len(domains) == 0 {
		return nil
	}
	out := make([]*xrayConf.NameServerConfig, 0, len(list))
	for _, ns := range list {
		scoped := *ns
		scoped.Domains = domains
		scoped.SkipFallback = true
		out = append(out, &scoped)
	}
	return out
}

// tierDomains collects one target's matchers across every tier as xray domain
// syntax; IP-plane and process entries carry no name and drop out.
func tierDomains(prof RoutingProfile, t string) []string {
	var raw []string
	for _, tier := range prof.Tiers {
		switch t {
		case routing.TargetDirect:
			raw = append(raw, tier.Direct...)
		case routing.TargetProxy:
			raw = append(raw, tier.Proxy...)
			// A route's names resolve like a proxied name: never pinned to
			// the direct resolver by a broader direct rule after it.
			for _, r := range tier.Routes {
				raw = append(raw, r.Match...)
			}
		}
	}
	return domainMatchers(raw)
}

// HostAddress has unexported fields and only UnmarshalJSON as a public
// constructor, so the map reaches HostsWrapper through a JSON round-trip.
func hostsWrapper(hosts map[string][]string) *xrayConf.HostsWrapper {
	if len(hosts) == 0 {
		return nil
	}
	b, err := json.Marshal(hosts)
	if err != nil {
		logfmt.Warnf("[Xray][DNS] hosts dropped: %v", err)
		return nil
	}
	var hw xrayConf.HostsWrapper
	if err := json.Unmarshal(b, &hw); err != nil {
		logfmt.Warnf("[Xray][DNS] hosts dropped: %v", err)
		return nil
	}
	return &hw
}

// generalNameServers returns the general servers, and those of them a proxied
// name may be asked of. With none left the default resolver stands in where
// one is needed: behind an empty list xray would ask a scoped direct resolver
// for every name.
func generalNameServers(servers []string, needed bool) (all, proxied []*xrayConf.NameServerConfig) {
	all = plainNameServers(servers)
	for _, ns := range all {
		if !asksPastRouting(ns) {
			proxied = append(proxied, ns)
		}
	}
	if needed && len(proxied) == 0 {
		proxied = plainNameServers([]string{dnsconfig.DefaultResolver})
	}
	return all, proxied
}

// NameLookup is whom the session asks for a proxied name, and how it gets there.
type NameLookup struct {
	servers     []string
	hosts       map[string][]string // may alone know a resolver's name
	localDirect bool                // a resolver on the local networks is asked past the tunnel
	strategies  map[string]string   // of the outbounds that have names looked up here, by tag
}

// SessionLookup is that of the session cfg makes with dns.
func SessionLookup(cfg *xrayConf.Config, dns dnsconfig.Config) NameLookup {
	proxied := slices.DeleteFunc(dns.NormalizedServers(""), func(server string) bool {
		if _, known := toXrayServer(server); !known {
			return true
		}
		return asksPastRouting(plainNameServers([]string{server})[0])
	})
	if len(proxied) == 0 {
		proxied = []string{dnsconfig.DefaultResolver}
	}
	strategies := map[string]string{}
	for _, ob := range cfg.OutboundConfigs {
		if ob.TargetStrategy != "" {
			strategies[ob.Tag] = ob.TargetStrategy
		}
	}
	return NameLookup{proxied, dns.NormalizedHosts(), hasOutbound(cfg, directTag), strategies}
}

// ResolverAddress is what the hosts give for a resolver's name: an address in a
// family the outbound carries or another name, nil for none.
func (l NameLookup) ResolverAddress(outboundTag, host string) xrayNet.Address {
	if known := hostsWithin(l.hosts, l.strategies[outboundTag])[host]; len(known) > 0 {
		return xrayNet.ParseAddress(known[0])
	}
	return nil
}

// hostsWithin are the hosts without the addresses an outbound with that strategy
// has no way to.
func hostsWithin(hosts map[string][]string, strategy string) map[string][]string {
	within := map[string][]string{}
	for host, known := range hosts {
		for _, address := range known {
			ip := net.ParseIP(address)
			if ip == nil || !(strategy == onlyIPv4 && ip.To4() == nil || strategy == onlyIPv6 && ip.To4() != nil) {
				within[host] = append(within[host], address)
			}
		}
	}
	return within
}

// asksPastRouting: xray dials a "+local" resolver itself, and "localhost" is
// the system's. xray decides by the parsed URL, which spells an address its
// own way ("localhost#" is "localhost").
func asksPastRouting(ns *xrayConf.NameServerConfig) bool {
	if !ns.Address.Family().IsDomain() {
		return false
	}
	u, err := url.Parse(ns.Address.Domain())
	return err == nil && (strings.HasSuffix(u.Scheme, "+local") || strings.EqualFold(u.String(), "localhost"))
}

// warnDefaultResolver logs the default resolver standing in among servers for
// the general ones.
func warnDefaultResolver(general, servers []*xrayConf.NameServerConfig) {
	isDefault := func(ns *xrayConf.NameServerConfig) bool {
		return ns.Tag == "" && ns.Address.String() == dnsconfig.DefaultResolver
	}
	if !slices.ContainsFunc(general, isDefault) && slices.ContainsFunc(servers, isDefault) {
		logfmt.Warnf("[Xray][DNS] no configured server is reached through the proxy: proxied names are asked of %s", dnsconfig.DefaultResolver)
	}
}

func plainNameServers(servers []string) []*xrayConf.NameServerConfig {
	var nsList []*xrayConf.NameServerConfig
	for _, s := range servers {
		xs, ok := toXrayServer(s)
		if !ok {
			logfmt.Warnf("[Xray][DNS] skipping %q: xray has no DoT (use https:// or a plain IP)", s)
			continue
		}
		ns := &xrayConf.NameServerConfig{}
		// A plain resolver may carry a non-standard port ("10.0.0.1:5353");
		// xray takes the port as its own field and would otherwise read the
		// whole string as a hostname that resolves to nothing.
		if dnsconfig.Scheme(xs) == "" {
			if host, port, err := net.SplitHostPort(xs); err == nil {
				if p, perr := strconv.Atoi(port); perr == nil && p > 0 && p <= 65535 {
					xs, ns.Port = host, uint16(p)
				}
			}
		}
		ns.Address = &xrayConf.Address{Address: xrayNet.ParseAddress(xs)}
		nsList = append(nsList, ns)
	}
	return nsList
}

// domainMatchers classifies entries into xray domain matchers
// (domain/full/keyword/regexp/geosite). IP and process entries carry no name
// and are dropped - they mean nothing to a per-server domain scope. The
// profile and the fake-ip filter are validated before they reach here.
func domainMatchers(filter []string) []string {
	var domains []string
	for _, f := range filter {
		kind, val, ok := routing.Classify(f)
		if !ok {
			continue
		}
		switch kind {
		case routing.KindGeoSite:
			domains = append(domains, "geosite:"+val)
		case routing.KindDomainSuffix:
			domains = append(domains, "domain:"+val)
		case routing.KindDomainFull:
			domains = append(domains, "full:"+val)
		case routing.KindDomainKeyword:
			domains = append(domains, val)
		case routing.KindDomainRegex:
			domains = append(domains, "regexp:"+val)
		}
	}
	return domains
}

func toXrayServer(s string) (string, bool) {
	switch dnsconfig.Scheme(s) {
	case "": // plain IP/host -> UDP
		return s, true
	case "https", "h2c", "tcp":
		return s, true
	case "quic":
		return "quic+local://" + s[len("quic://"):], true
	case "tls": // DoT - unsupported by xray
		return "", false
	default:
		return s, true // pass advanced schemes (https+local, tcp+local, …) through
	}
}
