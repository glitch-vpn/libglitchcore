package xrayconfig

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// serverList renders the resolvers as "address", "address#tag" for one with
// a tag of its own, and "address[domains]" for a scoped copy.
func serverList(cfg *xrayConf.Config) []string {
	var out []string
	for _, ns := range cfg.DNSConfig.Servers {
		s := ns.Address.String()
		if ns.Tag != "" {
			s += "#" + ns.Tag
		}
		if len(ns.Domains) > 0 {
			s += "[" + strings.Join(ns.Domains, ",") + "]"
		}
		out = append(out, s)
	}
	return out
}

func wantServers(t *testing.T, cfg *xrayConf.Config, want ...string) {
	t.Helper()
	got := serverList(cfg)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("servers = %v, want %v", got, want)
	}
}

// wantModuleQueryRules checks the rules ApplyDNS added ahead of the tiers,
// in order: with a direct outbound, the direct resolvers' queries to it when
// a resolver carries their tag, and the other resolvers' to it on the local
// networks; then the other resolvers' through the proxy; then the apps' :53.
func wantModuleQueryRules(t *testing.T, cfg *xrayConf.Config, before int) {
	t.Helper()
	rules := decodeRules(t, cfg.RouterConfig.RuleList)
	added := rules[:len(rules)-before]
	var want []ruleView
	if hasOutbound(cfg, directTag) {
		if slices.ContainsFunc(cfg.DNSConfig.Servers, func(ns *xrayConf.NameServerConfig) bool { return ns.Tag == dnsDirectTag }) {
			want = append(want, ruleView{InboundTag: []string{dnsDirectTag}, OutboundTag: directTag})
		}
		want = append(want, ruleView{InboundTag: []string{dnsInternalTag}, IP: routing.LocalNetworkCIDRs, OutboundTag: directTag})
	}
	want = append(want,
		ruleView{InboundTag: []string{dnsInternalTag}, OutboundTag: cfg.OutboundConfigs[0].Tag},
		ruleView{InboundTag: []string{AppTrafficTag, ProxyInboundTag, ForceProxyTag}, Port: "53", OutboundTag: dnsOutboundTag})
	if !reflect.DeepEqual(added, want) {
		t.Fatalf("added rules = %+v, want %+v", added, want)
	}
}

func appliedDNSConfig(t *testing.T, prof RoutingProfile, dns dnsconfig.Config) (*xrayConf.Config, int) {
	t.Helper()
	res, err := BuildConfig([]string{dnsTestLink}, BalancerOptions{}, prof, "warning")
	if err != nil {
		t.Fatal(err)
	}
	before := len(res.Config.RouterConfig.RuleList)
	ApplyDNS(res.Config, dns, prof)
	return res.Config, before
}

// The lookups the rules by address read ask only resolvers a proxy can reach
// for the session, all through it; with none there is no lookup, and no other
// resolver stands in. The session's own module and its rules stay as they are
// under AsIs, so a direct name keeps its direct resolvers.
func TestApplyDNS_NameLookupsGoThroughTheProxyOrNowhere(t *testing.T) {
	proxyAll := RoutingProfile{DomainStrategy: "IPIfNonMatch", Tiers: []routing.Tier{{Direct: []string{"domain:ru", "9.9.9.0/24"}}}}
	byNameOnly := RoutingProfile{DomainStrategy: "IPIfNonMatch", Tiers: []routing.Tier{{Direct: []string{"domain:ru"}}}}
	asIs, onDemand, directAll := proxyAll, proxyAll, proxyAll
	asIs.DomainStrategy, onDemand.DomainStrategy, directAll.Mode = "AsIs", "IPOnDemand", ModeDirectAll
	for _, c := range []struct {
		name    string
		prof    RoutingProfile
		servers []string
		want    string
	}{
		{"none named", proxyAll, nil, "1.1.1.1"},
		{"public", proxyAll, []string{"9.9.9.9", "tcp://8.8.8.8:53", "https://dns.google/dns-query"}, "9.9.9.9 tcp://8.8.8.8:53 https://dns.google/dns-query"},
		{"a router beside a public one", proxyAll, []string{"192.168.1.1", "https://10.0.0.2/dns-query", "9.9.9.9"}, "9.9.9.9"},
		{"a router alone", proxyAll, []string{"192.168.1.1:5353", "tcp://[fe80::1]", "http://router/dns-query"}, "none"},
		{"resolvers xray asks past the proxy", proxyAll, []string{"https+local://dns.google/dns-query", "localhost", "quic://dns.google", "tls://9.9.9.9"}, "none"},
		{"direct-all", directAll, []string{"192.168.1.1"}, "the session's own"},
		{"no rule by address", byNameOnly, []string{"9.9.9.9"}, "no lookups"},
		{"AsIs", asIs, []string{"9.9.9.9"}, "no lookups"},
		{"IPOnDemand", onDemand, []string{"9.9.9.9"}, "no lookups"},
	} {
		for _, mode := range []string{dnsconfig.ModeFakeIP, dnsconfig.ModeNormal} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				dns := dnsconfig.Config{Mode: mode, Servers: c.servers, DirectServers: []string{"77.88.8.8"}}
				res, err := BuildConfig([]string{dnsTestLink}, BalancerOptions{}, c.prof, "warning")
				if err != nil {
					t.Fatal(err)
				}
				lookups := ApplyDNS(res.Config, dns, c.prof)
				got := "no lookups"
				rules := decodeRules(t, res.Config.RouterConfig.RuleList)
				switch {
				case lookups == nil:
				case lookups.DirectAll:
					got = "the session's own"
				case lookups.Module == nil:
					got = "none"
				default:
					got = strings.Join(serverList(&xrayConf.Config{DNSConfig: lookups.Module}), " ")
					if want := (ruleView{InboundTag: []string{NameLookupTag}, OutboundTag: OutboundTag}); !reflect.DeepEqual(rules[0], want) {
						t.Errorf("first rule %+v, want %+v", rules[0], want)
					}
					if lookups.Module.Tag != NameLookupTag {
						t.Errorf("the lookups enter as %q", lookups.Module.Tag)
					}
					rules = rules[1:]
				}
				if got != c.want {
					t.Errorf("asked: %s, want %s", got, c.want)
				}
				if c.prof.DomainStrategy != "IPIfNonMatch" {
					return
				}
				plain := c.prof
				plain.DomainStrategy = "AsIs"
				same, _ := appliedDNSConfig(t, plain, dns)
				if !reflect.DeepEqual(serverList(res.Config), serverList(same)) {
					t.Errorf("the session asks %v, under AsIs %v", serverList(res.Config), serverList(same))
				}
				tag := func(rule ruleView) string { return strings.Join(rule.InboundTag, ",") }
				if module := decodeRules(t, same.RouterConfig.RuleList); tag(rules[0]) != tag(module[0]) || tag(rules[1]) != tag(module[1]) {
					t.Errorf("the session's own queries meet %+v, under AsIs %+v", rules[:2], module[:2])
				}
			})
		}
	}
}

// With fake-ip on, the resolvers behind fakedns carry the direct tag where
// the module looks up only to dial direct, and where the router looks names up
// itself (IPOnDemand in proxy-all) the general resolvers stand there alone,
// untagged. The filter's copy of the general resolver is untagged either way.
func TestApplyDNS_FakeIPModuleQueriesTravelWithTheirFlows(t *testing.T) {
	dns := dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"1.1.1.1"}, DirectServers: []string{"77.88.8.8"}, FakeIPFilter: []string{"full:outside.test"}}
	proxyAll := RoutingProfile{Tiers: []routing.Tier{{Direct: []string{"domain:ru"}, Block: []string{"192.0.2.0/24"}}}}
	direct := []string{"77.88.8.8#" + dnsDirectTag, "1.1.1.1#" + dnsDirectTag}

	cfg, before := appliedDNSConfig(t, proxyAll, dns)
	wantServers(t, cfg, append([]string{"1.1.1.1[full:outside.test]", "fakedns"}, direct...)...)
	wantModuleQueryRules(t, cfg, before)
	if cfg.DNSConfig.Tag != dnsInternalTag {
		t.Fatalf("DNSConfig.Tag = %q, want %q", cfg.DNSConfig.Tag, dnsInternalTag)
	}

	resolving := proxyAll
	resolving.DomainStrategy = "IPOnDemand"
	cfg, before = appliedDNSConfig(t, resolving, dns)
	wantServers(t, cfg, "1.1.1.1[full:outside.test]", "fakedns", "1.1.1.1")
	wantModuleQueryRules(t, cfg, before)

	for _, strategy := range []string{"IPIfNonMatch", "IPOnDemand"} {
		directAll := RoutingProfile{Mode: ModeDirectAll, DomainStrategy: strategy, Tiers: []routing.Tier{{Proxy: []string{"domain:youtube.com"}}}}
		cfg, before = appliedDNSConfig(t, directAll, dns)
		wantServers(t, cfg, append([]string{"1.1.1.1[full:outside.test]", "fakedns"}, direct...)...)
		wantModuleQueryRules(t, cfg, before)
	}

	// No direct outbound: nothing is direct, so no lookup is made to dial
	// direct, and whatever the direct resolvers are asked goes as the default
	// outbound dials.
	cfg, before = appliedDNSConfig(t, RoutingProfile{}, dns)
	if hasOutbound(cfg, directTag) {
		t.Fatal("an empty profile made a direct outbound")
	}
	wantServers(t, cfg, append([]string{"1.1.1.1[full:outside.test]", "fakedns"}, direct...)...)
	wantModuleQueryRules(t, cfg, before)
}
