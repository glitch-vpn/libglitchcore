package xrayconfig

import (
	"bytes"
	"log"
	"slices"
	"strings"
	"testing"

	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// A name that travels through the proxy is asked of a resolver reached through
// the proxy. The resolvers xray dials itself, and the system's, answer only
// where a name is looked up to go direct.
func TestApplyDNS_ProxiedNamesAskResolversBehindTheProxy(t *testing.T) {
	const (
		doq       = "quic://dns.adguard.com"
		xrayDoQ   = "quic+local://dns.adguard.com"
		directDNS = "77.88.8.8"
		taggedDNS = directDNS + "#" + dnsDirectTag
		taggedDoQ = xrayDoQ + "#" + dnsDirectTag
	)
	proxyAll := RoutingProfile{Tiers: []routing.Tier{{Proxy: []string{"domain:vk.ru"}, Direct: []string{"domain:ru"}}}}
	resolving := proxyAll
	resolving.DomainStrategy = strategyIPIfNonMatch
	directAll := RoutingProfile{Mode: ModeDirectAll, Tiers: []routing.Tier{{Proxy: []string{"domain:youtube.com"}}}}
	resolvingDirectAll := directAll
	resolvingDirectAll.DomainStrategy = strategyIPIfNonMatch
	filter := []string{"full:outside.test"}

	for _, c := range []struct {
		name string
		prof RoutingProfile
		dns  dnsconfig.Config
		want []string
	}{
		{"normal", proxyAll, dnsconfig.Config{Servers: []string{doq, "9.9.9.9"}}, []string{"9.9.9.9"}},
		{"normal, upper case", proxyAll, dnsconfig.Config{Servers: []string{"QUIC://dns.adguard.com", "HTTPS+LOCAL://dns.google/dns-query", "9.9.9.9"}}, []string{"9.9.9.9"}},
		{"normal, every local scheme", proxyAll, dnsconfig.Config{Servers: []string{"https+local://dns.google/dns-query", "h2c+local://dns.google/dns-query", "tcp+local://8.8.8.8", "udp+local://8.8.8.8", xrayDoQ, "9.9.9.9"}}, []string{"9.9.9.9"}},
		{"normal, the system resolver", proxyAll, dnsconfig.Config{Servers: []string{"localhost", "LocalHost:53", "9.9.9.9"}}, []string{"9.9.9.9"}},
		{"normal, spellings xray reads as the system resolver", proxyAll, dnsconfig.Config{Servers: []string{"localhost#", "LOCALHOST#:53", "[localhost#]", "9.9.9.9"}}, []string{"9.9.9.9"}},
		{"fake-ip filter, a spelling of the system resolver", proxyAll, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"localhost#", "9.9.9.9"}, FakeIPFilter: filter},
			[]string{"9.9.9.9[full:outside.test]", "fakedns", "localhost##" + dnsDirectTag, "9.9.9.9#" + dnsDirectTag}},
		{"normal, only a direct resolver", proxyAll, dnsconfig.Config{DirectServers: []string{directDNS}},
			[]string{dnsconfig.DefaultResolver + "[domain:vk.ru]", taggedDNS + "[domain:ru]", dnsconfig.DefaultResolver}},
		{"normal, direct-all, only a direct resolver", directAll, dnsconfig.Config{DirectServers: []string{directDNS}},
			[]string{dnsconfig.DefaultResolver + "[domain:youtube.com]", taggedDNS}},
		{"normal, resolving router, only hosts", resolving, dnsconfig.Config{Hosts: map[string][]string{"doh.example": {"192.0.2.7"}}}, []string{dnsconfig.DefaultResolver}},
		{"normal, resolving router, only IPv6 off", resolving, dnsconfig.Config{DisableIPv6: true}, []string{dnsconfig.DefaultResolver}},
		{"normal, none left", proxyAll, dnsconfig.Config{Servers: []string{doq, "localhost"}}, []string{dnsconfig.DefaultResolver}},
		{"normal, only DoT", proxyAll, dnsconfig.Config{Servers: []string{"tls://9.9.9.9"}}, []string{dnsconfig.DefaultResolver}},
		{"normal, none left beside a direct resolver", proxyAll, dnsconfig.Config{Servers: []string{doq}, DirectServers: []string{directDNS}},
			[]string{dnsconfig.DefaultResolver + "[domain:vk.ru]", taggedDNS + "[domain:ru]", dnsconfig.DefaultResolver}},
		{"normal, a direct DoQ resolver", proxyAll, dnsconfig.Config{Servers: []string{"9.9.9.9"}, DirectServers: []string{"QUIC://dns.adguard.com"}},
			[]string{"9.9.9.9[domain:vk.ru]", taggedDoQ + "[domain:ru]", "9.9.9.9"}},
		{"normal, direct-all", directAll, dnsconfig.Config{Servers: []string{doq, "9.9.9.9"}},
			[]string{"9.9.9.9[domain:youtube.com]", taggedDoQ, "9.9.9.9#" + dnsDirectTag}},
		{"fake-ip filter", proxyAll, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{doq, "9.9.9.9"}, FakeIPFilter: filter},
			[]string{"9.9.9.9[full:outside.test]", "fakedns", taggedDoQ, "9.9.9.9#" + dnsDirectTag}},
		{"fake-ip filter, none left", proxyAll, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{doq}, FakeIPFilter: filter},
			[]string{dnsconfig.DefaultResolver + "[full:outside.test]", "fakedns", taggedDoQ}},
		{"fake-ip, resolving router", resolving, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{doq, "9.9.9.9"}}, []string{"fakedns", "9.9.9.9"}},
		{"fake-ip, resolving router, none left", resolving, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{doq}}, []string{"fakedns", dnsconfig.DefaultResolver}},
		{"fake-ip, direct lookups", proxyAll, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{doq}}, []string{"fakedns", taggedDoQ}},
		{"fake-ip, direct-all", directAll, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{doq}}, []string{"fakedns", taggedDoQ}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, before := appliedDNSConfig(t, c.prof, c.dns)
			if cfg.DNSConfig == nil {
				t.Fatalf("no DNS config, want servers %v", c.want)
			}
			wantServers(t, cfg, c.want...)
			wantModuleQueryRules(t, cfg, before)
			if _, err := cfg.Build(); err != nil {
				t.Fatal(err)
			}
		})
	}

	for name, c := range map[string]struct {
		prof RoutingProfile
		dns  dnsconfig.Config
	}{
		"nothing configured":                    {resolving, dnsconfig.Config{}},
		"only hosts, nothing resolves to route": {proxyAll, dnsconfig.Config{Hosts: map[string][]string{"doh.example": {"192.0.2.7"}}}},
		"only IPv6 off, direct-all":             {resolvingDirectAll, dnsconfig.Config{DisableIPv6: true}},
	} {
		t.Run("no resolver: "+name, func(t *testing.T) {
			if cfg, _ := appliedDNSConfig(t, c.prof, c.dns); cfg.DNSConfig != nil && len(cfg.DNSConfig.Servers) > 0 {
				t.Fatalf("servers = %v, want none", serverList(cfg))
			}
		})
	}
}

// A lookup through one server asks whom the session asks for a proxied name.
func TestSessionLookupAsksTheSessionsResolvers(t *testing.T) {
	for _, c := range []struct{ servers, want []string }{
		{nil, []string{dnsconfig.DefaultResolver}},
		{[]string{"tls://9.9.9.9"}, []string{dnsconfig.DefaultResolver}},
		{[]string{"localhost", "quic://dns.adguard.com", "https+local://dns.google/dns-query"}, []string{dnsconfig.DefaultResolver}},
		{[]string{"TLS://9.9.9.9", " 9.9.9.9:5353 ", "localhost", "https://dns.google/dns-query"}, []string{"9.9.9.9:5353", "https://dns.google/dns-query"}},
	} {
		if got := SessionLookup(&xrayConf.Config{}, dnsconfig.Config{Servers: c.servers}).servers; !slices.Equal(got, c.want) {
			t.Errorf("%q: %q, want %q", c.servers, got, c.want)
		}
	}
}

// The log names the default resolver only where the configuration asks it in
// place of the caller's own.
func TestApplyDNS_LogsTheDefaultResolverWhereItIsAsked(t *testing.T) {
	const doq = "quic://dns.adguard.com"
	proxyAll := RoutingProfile{Tiers: []routing.Tier{{Direct: []string{"domain:ru"}}}}
	directAll := RoutingProfile{Mode: ModeDirectAll}
	proxiedDomain := RoutingProfile{Mode: ModeDirectAll, Tiers: []routing.Tier{{Proxy: []string{"domain:youtube.com"}}}}
	filter := []string{"full:outside.test"}
	for _, c := range []struct {
		name string
		prof RoutingProfile
		dns  dnsconfig.Config
		want bool
	}{
		{"normal", proxyAll, dnsconfig.Config{Servers: []string{doq}}, true},
		{"normal, only a direct resolver", proxyAll, dnsconfig.Config{DirectServers: []string{"77.88.8.8"}}, true},
		{"normal, configured by the caller", proxyAll, dnsconfig.Config{Servers: []string{doq, dnsconfig.DefaultResolver}}, false},
		{"direct-all with a proxied domain", proxiedDomain, dnsconfig.Config{Servers: []string{doq}}, true},
		{"direct-all", directAll, dnsconfig.Config{Servers: []string{doq}}, false},
		{"fake-ip with a filter", proxyAll, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{doq}, FakeIPFilter: filter}, true},
		{"fake-ip", proxyAll, dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{doq}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&out)
			defer log.SetOutput(previous)
			appliedDNSConfig(t, c.prof, c.dns)
			if got := strings.Contains(out.String(), "asked of "+dnsconfig.DefaultResolver); got != c.want {
				t.Errorf("logged = %t, want %t: %s", got, c.want, out.String())
			}
		})
	}
}

// The names of a WireGuard tunnel are asked apart from the session's own.
func TestTunnelNames_LogsTheDefaultResolverWhereItIsAsked(t *testing.T) {
	for _, c := range []struct {
		servers []string
		want    bool
	}{
		{nil, false},
		{[]string{"9.9.9.9"}, false},
		{[]string{dnsconfig.DefaultResolver, "localhost"}, false},
		{[]string{"localhost"}, true},
		{[]string{"quic://dns.adguard.com"}, true},
		{[]string{"https+local://dns.google/dns-query"}, true},
	} {
		var out bytes.Buffer
		previous := log.Writer()
		log.SetOutput(&out)
		cfg := &xrayConf.Config{RouterConfig: &xrayConf.RouterConfig{}, OutboundConfigs: []xrayConf.OutboundDetourConfig{{Protocol: "wireguard", Tag: OutboundTag, TargetStrategy: onlyIPv4}}}
		dns := dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: c.servers}
		ApplyDNS(cfg, dns, RoutingProfile{})
		TunnelNames(cfg, dns)
		log.SetOutput(previous)
		if got := strings.Contains(out.String(), "asked of "+dnsconfig.DefaultResolver); got != c.want {
			t.Errorf("%q: logged = %t, want %t: %s", c.servers, got, c.want, out.String())
		}
	}
}

// Such a server takes UDP on its own port, beside the stream, and often only the
// stream's is reachable.
func TestApplyDNS_ShadowsocksOverAStreamIsAskedOverTCP(t *testing.T) {
	const plain = "ss://aes-256-gcm:fixture@192.0.2.1:443"
	for _, c := range []struct {
		name, link string
		dns        dnsconfig.Config
		want       []string
	}{
		{"no resolver of the person's", plain + "?type=ws&security=tls", dnsconfig.Config{}, []string{"tcp://" + dnsconfig.DefaultResolver + ":53"}},
		{"TLS alone", plain + "?security=tls", dnsconfig.Config{Servers: []string{"9.9.9.9:5353", "[2001:db8::1]:53"}}, []string{"tcp://9.9.9.9:5353", "tcp://[2001:db8::1]:53"}},
		{"what is no plain resolver", plain + "?type=ws", dnsconfig.Config{Servers: []string{"192.168.1.1", "https://dns.google/dns-query"}}, []string{"192.168.1.1", "https://dns.google/dns-query"}},
		{"a direct resolver", plain + "?type=ws", dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"9.9.9.9"}}, []string{"fakedns", "9.9.9.9#" + dnsDirectTag}},
		{"plain Shadowsocks", plain, dnsconfig.Config{Servers: []string{"9.9.9.9"}}, []string{"9.9.9.9"}},
		{"another protocol", testLocalVLESS + "type=ws", dnsconfig.Config{Servers: []string{"9.9.9.9"}}, []string{"9.9.9.9"}},
	} {
		cfg := buildLink(t, c.link).Config
		ApplyDNS(cfg, c.dns, RoutingProfile{})
		var got []string
		for _, ns := range cfg.DNSConfig.Servers {
			server := ns.Address.String()
			if ns.Tag != "" {
				server += "#" + ns.Tag
			}
			got = append(got, server)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	cfg := buildLink(t, plain).Config
	ApplyDNS(cfg, dnsconfig.Config{}, RoutingProfile{})
	if cfg.DNSConfig != nil {
		t.Errorf("plain Shadowsocks without a resolver got %+v", cfg.DNSConfig)
	}
}

// The IPv6 address stands beside the default resolver, not one at a port of its own.
func TestTunnelNames_AsksTheDefaultResolverOverIPv6(t *testing.T) {
	for _, c := range []struct{ servers, want []string }{
		{nil, []string{dnsconfig.DefaultResolver, dnsconfig.DefaultResolverIPv6}},
		{[]string{"8.8.8.8", dnsconfig.DefaultResolver}, []string{"8.8.8.8", dnsconfig.DefaultResolver, dnsconfig.DefaultResolverIPv6}},
		{[]string{dnsconfig.DefaultResolver + ":5353"}, []string{dnsconfig.DefaultResolver}},
		{[]string{"8.8.8.8"}, []string{"8.8.8.8"}},
	} {
		cfg := &xrayConf.Config{RouterConfig: &xrayConf.RouterConfig{}, OutboundConfigs: []xrayConf.OutboundDetourConfig{{Protocol: "wireguard", Tag: OutboundTag, TargetStrategy: onlyIPv6}}}
		var got []string
		for _, ns := range TunnelNames(cfg, dnsconfig.Config{Servers: c.servers}).Servers {
			got = append(got, strings.Trim(ns.Address.String(), "[]"))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: %q, want %q", c.servers, got, c.want)
		}
	}
}
