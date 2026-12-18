// Package mihomoconfig builds a mihomo *config.Config from share links (no YAML round-trip).
package mihomoconfig

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
	"github.com/glitch-vpn/libglitchcore/internal/vlessencryption"
	"github.com/glitch-vpn/libglitchcore/internal/vmesslink"
	"github.com/metacubex/mihomo/common/orderedmap"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	T "github.com/metacubex/mihomo/tunnel"
)

const (
	// Balancer proxy group; the selection watcher looks it up in tunnel.Proxies().
	GroupTag = "vpn"
	// Matches the xray observatory default probe URL.
	probeURL = "https://www.gstatic.com/generate_204"

	// Apart from xray's pools (xrayconfig/dns.go), so that an address an app
	// kept from one engine names one site under the other. The TUN's own
	// 198.18.0.1 is the pool's gateway, which is never given out.
	fakeIPRange  = "198.18.0.1/16"
	fakeIPRange6 = "fc00:4000::/18"
)

// TunInbound: Android adopts a VpnService fd; desktop creates the adapter.
type TunInbound struct {
	RouteAddress   []netip.Prefix
	FileDescriptor int    // > 0 -> adopt this fd (Android VpnService)
	Device         string // desktop adapter name (e.g. "GlitchVPN")
	MTU            int
	// UDPTimeoutSec is how long an idle UDP flow lives, in seconds; 0 keeps
	// mihomo's own.
	UDPTimeoutSec int
	// ProcessFirst puts the process rules ahead of the tiers, so a process's
	// flow meets every block first (processFirstRules). Set where mihomo reads
	// the app behind a flow: the desktop adapter.
	ProcessFirst bool
	// StrictRoute has the platform refuse what would bypass the TUN's
	// :53 hijack: on Windows, sing-tun's firewall rules block DNS on any
	// interface but the TUN for every process but the core's own, and IPv6
	// when the TUN has no IPv6 address.
	StrictRoute bool
	DNS         dnsconfig.Config
}

// Inbound: loopback mixed (proxy mode), the core's tun2socks bridge, or
// native TUN.
type Inbound struct {
	MixedPort int         // > 0 -> loopback socks/http on 127.0.0.1
	Tun       *TunInbound // non-nil -> native TUN inbound
	// Bridge: the core's tun2socks bridge hands mihomo's tunnel the TUN's
	// flows in process.
	Bridge bool
	// Windows bridge: bind outbounds to the physical NIC, not our TUN.
	Interface string
	// ForceProxy adds the rule that always tunnels flows named
	// ForceProxyInName (the bridge's process->proxy dialer).
	ForceProxy bool
	// ForceDirect adds the rules that send flows named ForceDirectInName (the
	// bridge's process->direct dialer) direct once every tier's block has
	// passed on them.
	ForceDirect bool
	// Proxy-mode and bridge DNS (native TUN uses TunInbound.DNS). With
	// fake-ip on the bridge, mihomo's resolver answers the :53 the bridge
	// hands it.
	DNS dnsconfig.Config
	// ProxyUser and ProxyPass gate MixedPort, which then carries TCP only.
	// Empty leaves it open, which only a caller's proxy mode without
	// credentials asks for.
	ProxyUser, ProxyPass string
}

// ForceProxyInName is the inbound name the bridge's force-proxy flows carry.
const ForceProxyInName = "forceproxy"

// ForceDirectInName is the inbound name the bridge's force-direct flows carry.
const ForceDirectInName = "forcedirect"

// DirectFlowsSubRule names the sub-rule that holds the force-direct flows' blocks.
const DirectFlowsSubRule = "direct-flows"

// forceFlowsSubRule names the sub-rule that holds the force-proxy flows' rules.
const forceFlowsSubRule = "force-flows"

// ProxyInName names the proxy-mode listener.
const ProxyInName = "proxy"

type Options struct {
	Strategy string // balancer group type ("" = url-test)
	// DisableSniffing: domains then come only from DNS - flows that bypass it
	// lose domain-rule matching; in normal DNS mode domain routing stops entirely.
	DisableSniffing bool
	ProbeURL        string // balancer health-check URL ("" = generate_204)
	// Per-proxy uTLS fingerprint (mihomo dropped global-client-fingerprint in v1.19).
	Fingerprint string
	// HopResolver is the DNS server, host:port over TCP, that a chain's UDP
	// hop given by name is looked up on through the hop before it
	// ("" = DefaultHopResolver).
	HopResolver string
}

// uTLS fingerprints mihomo accepts (differs from xray's set).
var MihomoFingerprints = []string{
	"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
	"random", "randomized", "chrome120", "firefox120", "safari16",
}

func ValidFingerprint(fp string) bool {
	for _, f := range MihomoFingerprints {
		if f == fp {
			return true
		}
	}
	return false
}

// BuildConfig: one link -> that proxy; multiple -> balancer group.
func BuildConfig(links []string, in Inbound, opts Options, prof routing.Profile) (*config.Config, error) {
	raw, err := BuildRawConfig(links, in, opts, prof)
	if err != nil {
		return nil, err
	}
	return config.ParseRawConfig(raw)
}

func BuildRawConfig(links []string, in Inbound, opts Options, prof routing.Profile) (*config.RawConfig, error) {
	raw, geoRules, err := buildRaw(links, in, opts, prof)
	if err != nil {
		return nil, err
	}
	// mihomo reads the filter in fake-ip mode only.
	var filter []string
	if raw.DNS.EnhancedMode == C.DNSFakeIP {
		filter = raw.DNS.FakeIPFilter
	}
	if err := checkGeoAssets(geoRules, filter); err != nil {
		return nil, err
	}
	return raw, nil
}

// buildRaw is the config as mihomo reads it before parsing, with the rules
// whose geo lists have to exist.
func buildRaw(links []string, in Inbound, opts Options, prof routing.Profile) (*config.RawConfig, []string, error) {
	if in.MixedPort <= 0 && in.Tun == nil && !in.Bridge {
		return nil, nil, fmt.Errorf("no inbound: set MixedPort, Tun or Bridge")
	}

	raw := config.DefaultRawConfig()
	raw.AllowLan = false
	raw.Mode = T.Rule
	// The core reads mihomo's events through its subscription; its own printer
	// stays off, from the moment ApplyConfig sets this level.
	raw.LogLevel = log.SILENT
	if prof.DisableIPv6 {
		// Resolver stops returning AAAA; the ::/0 REJECT (buildRules) kills v6
		// flows that arrive as literals.
		raw.IPv6 = false
	}
	// v2fly .dat from the home dir; the caller owns the files. GeoAutoUpdate
	// only governs the periodic updater - mihomo also bootstraps a missing or
	// unverifiable .dat by downloading it when a GEOSITE/GEOIP rule is parsed
	// (rules/common/geosite.go -> geodata.InitGeoSite). Blanking the URLs turns
	// that fetch into a start failure: fetching geo data behind the caller's
	// back is not an engine's call to make.
	raw.GeodataMode = true
	raw.GeoAutoUpdate = false
	raw.GeoXUrl = config.RawGeoXUrl{}
	// The IP->domain mapping lives in the DNS layer, so switching the sniffer
	// off never breaks fake-ip itself. ParsePureIp is what makes the sniffer
	// act on a flow addressed by IP; without it only force-domain names would
	// be sniffed. OverrideDest stays off so the dial keeps the IP and the name
	// only steers the rules, as xray's routeOnly does. ForceDnsMapping stays
	// off: a name DNS already supplied is authoritative, and sniffing would
	// let the app's own bytes disagree with it.
	raw.Sniffer = config.RawSniffer{
		Enable:       !opts.DisableSniffing,
		ParsePureIp:  true,
		OverrideDest: false,
		Sniff: map[string]config.RawSniffingConfig{
			"TLS":  {Ports: []string{"443"}},
			"HTTP": {Ports: []string{"80", "8080-8880"}},
			"QUIC": {Ports: []string{"443"}},
		},
	}
	if prof.LocalNetworks {
		// A local destination keeps its address-based routing instead of being
		// re-routed by a name read from its traffic. Fake-ip restoration is not
		// the sniffer's, so it is unaffected.
		raw.Sniffer.SkipDstAddress = routing.LocalNetworkCIDRs
	}

	if in.MixedPort > 0 {
		// The core binds this listener itself (listenProxyInbound), so the
		// bind's own error reaches the start; handed to mihomo's executor, a
		// failed bind is only logged.
		listener := map[string]any{
			"name":   ProxyInName,
			"type":   "mixed",
			"listen": "127.0.0.1",
			"port":   in.MixedPort,
			"udp":    true,
		}
		if in.ProxyUser != "" && in.ProxyPass != "" {
			// UDP off: SOCKS5 UDP is not bound to the authenticated
			// connection, so the credentials could not cover it.
			listener["users"] = []map[string]any{{"username": in.ProxyUser, "password": in.ProxyPass}}
			listener["udp"] = false
		}
		raw.Listeners = append(raw.Listeners, listener)
	}
	target := Target(links)
	if in.MixedPort > 0 || in.Bridge {
		applyHosts(raw, in.DNS)
	}
	if in.MixedPort > 0 {
		// No app asks this resolver, so it has no listener and maps no name to a
		// fake address; it resolves what the engine dials, on the session's
		// resolvers. Left off, mihomo falls back to the system's resolver, and
		// on Android to public servers of its own.
		proxyDNS := in.DNS
		proxyDNS.Mode = dnsconfig.ModeNormal
		raw.DNS.IPv6 = !proxyDNS.DisableIPv6
		applyAnsweredDNS(raw, proxyDNS, prof, target, "")
	}
	if in.Bridge {
		// The bridge's TUN carries v4 only, so no AAAA is answered: a real v6
		// address would be reached outside the tunnel.
		raw.DNS.IPv6 = false
		applyAnsweredDNS(raw, in.DNS, prof, target, fakeIPRange)
	}
	if in.Interface != "" {
		raw.Interface = in.Interface
	}
	if in.Tun != nil {
		applyTun(raw, in.Tun, prof, target)
		applyHosts(raw, in.Tun.DNS)
	}

	resolvers := OutboundResolvers(in)
	names := ProxyNames(links)
	ni := 0
	for i, link := range links {
		trimmed := strings.TrimSpace(link)
		if trimmed == "" {
			continue
		}
		proxy, err := proxyFromLink(trimmed, names[ni], resolvers, opts.Fingerprint)
		ni++
		if err != nil {
			return nil, nil, fmt.Errorf("link %d: %w", i, err)
		}
		raw.Proxy = append(raw.Proxy, proxy)
	}
	if len(names) == 0 {
		return nil, nil, linkverdict.New(linkverdict.Malformed, "missing link")
	}

	if len(names) > 1 {
		group, err := balancerGroup(GroupTag, names, opts.Strategy, opts.ProbeURL)
		if err != nil {
			return nil, nil, err
		}
		raw.ProxyGroup = []map[string]any{group}
	}
	named, err := addNamedProxies(raw, names, prof, opts, resolvers)
	if err != nil {
		return nil, nil, err
	}

	var rules []string
	var appSubRules map[string][]string
	if in.Tun != nil && in.Tun.ProcessFirst {
		var appRules []string
		appRules, appSubRules = processFirstRules(prof, target)
		rules = append(append(killSwitchRules(prof), appRules...), tierRules(prof, target, named)...)
	} else {
		rules = buildRules(prof, target, in.ForceProxy, in.ForceDirect, named)
	}
	rules = append(fakePoolRejectRules(raw), rules...)
	raw.Rule = rules
	geoRules := rules
	for name, subRule := range appSubRules {
		if raw.SubRules == nil {
			raw.SubRules = map[string][]string{}
		}
		raw.SubRules[name] = subRule
		geoRules = append(append([]string{}, geoRules...), subRule...)
	}
	if geo := policyGeoRules(raw); len(geo) > 0 {
		geoRules = append(append([]string{}, geoRules...), geo...)
	}
	if in.ForceDirect && prof.HasBlock() {
		subRule := directFlowRules(prof)
		if raw.SubRules == nil {
			raw.SubRules = map[string][]string{}
		}
		raw.SubRules[DirectFlowsSubRule] = subRule
		geoRules = append(append([]string{}, geoRules...), subRule...)
	}
	if in.ForceProxy && forceFlowsNeedSubRule(prof) {
		if raw.SubRules == nil {
			raw.SubRules = map[string][]string{}
		}
		raw.SubRules[forceFlowsSubRule] = forceFlowRules(prof, target)
		geoRules = append(append([]string{}, geoRules...), raw.SubRules[forceFlowsSubRule]...)
	}

	return raw, geoRules, nil
}

// checkGeoAssets validates the caller's .dat files before mihomo reaches its
// own bootstrap path. That path does not just download: a file that fails
// mihomo's CN-load check is **deleted** first, and with the URLs blanked
// nothing replaces it - so a slimmed or truncated file supplied by the caller
// would be destroyed. Verifying here fails the start with the file intact.
func checkGeoAssets(rules, fakeIPFilter []string) error {
	var needSite, needIP bool
	for _, r := range rules {
		switch {
		case strings.HasPrefix(r, "GEOSITE,"):
			needSite = true
		case strings.HasPrefix(r, "GEOIP,"):
			needIP = true
		}
	}
	for _, f := range fakeIPFilter {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(f)), "geosite:") {
			needSite = true
		}
	}
	// C.Path resolves these against the home dir the caller's asset dir set,
	// and sets C.GeositeName/C.GeoipName to the filenames it found.
	if needSite {
		if err := requireGeoFile(C.Path.GeoSite(), C.GeositeName, "geosite.dat"); err != nil {
			return err
		}
	}
	if needIP {
		if err := requireGeoFile(C.Path.GeoIP(), C.GeoipName, "geoip.dat"); err != nil {
			return err
		}
	}
	return nil
}

func requireGeoFile(path, listName, label string) error {
	st, err := os.Stat(path)
	if path == "" || err != nil || st.IsDir() {
		return fmt.Errorf("%s not found (looked for %q); the caller supplies geo assets", label, path)
	}
	if err := geodata.Verify(listName); err != nil {
		return fmt.Errorf("%s at %q is unusable by mihomo (it validates by loading the \"cn\" list): %w", label, path, err)
	}
	return nil
}

// buildRules translates the routing profile into mihomo rule lines. target is
// where unlisted traffic goes; an empty profile yields just MATCH,target.
// Priority (first match wins): kill-switches -> tiers in order, each as its
// routing.Tier.Steps -> local -> mode catch-all. forceProxy adds the
// bridge's always-tunnel flows right after the kill-switches: they meet every
// tier's block and the local networks, then reach the proxy even in direct-all
// mode.
func buildRules(p routing.Profile, target string, forceProxy, forceDirect bool, named map[string]string) []string {
	rules := killSwitchRules(p)
	if forceProxy {
		if forceFlowsNeedSubRule(p) {
			rules = append(rules, "SUB-RULE,(IN-NAME,"+ForceProxyInName+"),"+forceFlowsSubRule)
		} else {
			rules = append(rules, "IN-NAME,"+ForceProxyInName+","+target)
		}
		// mihomo skips a matched rule whose proxy lacks UDP and moves on to the
		// next one; this keeps such a flow from falling through to the tiers.
		rules = append(rules, "IN-NAME,"+ForceProxyInName+",REJECT")
	}
	if forceDirect {
		// DIRECT never lacks UDP, so no REJECT guard follows.
		if p.HasBlock() {
			rules = append(rules, "SUB-RULE,(IN-NAME,"+ForceDirectInName+"),"+DirectFlowsSubRule)
		} else {
			rules = append(rules, "IN-NAME,"+ForceDirectInName+",DIRECT")
		}
	}
	return append(rules, tierRules(p, target, named)...)
}

// killSwitchRules lead every list: nothing below them reaches a flow they refuse.
func killSwitchRules(p routing.Profile) []string {
	var rules []string
	if p.DisableIPv6 {
		rules = append(rules, "IP-CIDR,::/0,REJECT,no-resolve")
	}
	if p.DisableUDP {
		// :53 stays open so DNS keeps resolving.
		rules = append(rules, "AND,((NETWORK,udp),(NOT,((DST-PORT,53)))),REJECT")
	}
	return rules
}

// tierRules are the tiers in order, the local networks and the mode's catch-all.
func tierRules(p routing.Profile, target string, named map[string]string) []string {
	var rules []string
	outcomes := map[string]string{routing.TargetBlock: "REJECT", routing.TargetDirect: "DIRECT", routing.TargetProxy: target}
	for _, tier := range p.Tiers {
		for _, step := range tier.Steps() {
			outcome := outcomes[step.Target]
			if step.Target == routing.TargetRoute {
				outcome = named[step.To]
			}
			rules = append(rules, stepLines(step, outcome)...)
		}
	}
	catchAll := target
	if p.ResolvedMode() == routing.ModeDirectAll {
		catchAll = "DIRECT"
	}
	if p.LocalNetworks {
		// DIRECT dials the flow's host when it has one, so only a flow without
		// a name goes direct on a local address.
		rules = append(rules, "DOMAIN-REGEX,.,"+catchAll)
		for _, cidr := range routing.LocalNetworkCIDRs {
			rules = append(rules, "IP-CIDR,"+cidr+",DIRECT,no-resolve")
		}
	}
	rules = append(rules, "MATCH,"+catchAll)
	return rules
}

// fakePoolRejectRules refuses a flow still addressed by a fake-ip: one whose
// record is gone. The sniffer would read a name from its bytes and route it by
// that name, dialing the fake address. A flow whose record exists has had its
// address cleared for its name, so no address rule matches it. The rules lead
// the list, so every flow, force-proxy ones included, meets them first.
func fakePoolRejectRules(raw *config.RawConfig) []string {
	if raw.DNS.EnhancedMode != C.DNSFakeIP {
		return nil
	}
	var rules []string
	for _, pool := range []string{raw.DNS.FakeIPRange, raw.DNS.FakeIPRange6} {
		if pool != "" {
			rules = append(rules, "IP-CIDR,"+routing.NormalizeCIDR(pool)+",REJECT,no-resolve")
		}
	}
	return rules
}

// forceFlowsNeedSubRule: the force-proxy flows go straight to the proxy unless
// a tier blocks something or local networks are sent direct.
func forceFlowsNeedSubRule(p routing.Profile) bool {
	return p.HasBlock() || p.LocalNetworks
}

// forceFlowRules is the sub-rule the force-proxy flows enter: every tier's
// block entries in tier order, the local networks when the profile sends them
// direct, then the proxy. Only those flows see it.
func forceFlowRules(p routing.Profile, target string) []string {
	var rules []string
	for _, tier := range p.Tiers {
		for _, step := range tier.Steps() {
			if step.Target == routing.TargetBlock && len(step.Also) == 0 {
				rules = append(rules, stepLines(step, "REJECT")...)
			}
		}
	}
	if p.LocalNetworks {
		rules = append(rules, "DOMAIN-REGEX,.,"+target)
		for _, cidr := range routing.LocalNetworkCIDRs {
			rules = append(rules, "IP-CIDR,"+cidr+",DIRECT,no-resolve")
		}
	}
	return append(rules, "MATCH,"+target)
}

// directFlowRules is the sub-rule the force-direct flows enter: every tier's
// block entries in tier order, then DIRECT. Only those flows see it. The
// address rules keep no-resolve: the dialer of these flows checks a flow's
// name and every address it resolves to against these lines itself, and dials
// only what passed (mihomoBridgeProxy in the tun2socks variant; on mihomo's own
// TUN, the outbound that guardDirectAppAddressBlocks swaps in for the sub-rule's
// address rules).
func directFlowRules(p routing.Profile) []string {
	var rules []string
	for _, tier := range p.Tiers {
		for _, step := range tier.Steps() {
			if step.Target == routing.TargetBlock && len(step.Also) == 0 {
				rules = append(rules, stepLines(step, "REJECT")...)
			}
		}
	}
	return append(rules, "MATCH,DIRECT")
}

// stepLines is the step as mihomo rule lines routing to target: one line per
// entry, or, for a step pairing two planes, one AND line.
func stepLines(step routing.Step, target string) []string {
	if len(step.Also) == 0 {
		var lines []string
		for _, e := range step.Entries {
			if condition := ruleCondition(e, target); condition != "" {
				lines = append(lines, condition)
			}
		}
		return lines
	}
	entries, also := anyOf(step.Entries), anyOf(step.Also)
	if entries == "" || also == "" {
		return nil
	}
	return []string{"AND,(" + entries + "," + also + ")," + target}
}

// anyOf is a logic rule operand matching any of the entries.
func anyOf(entries []routing.Entry) string {
	var operands []string
	for _, e := range entries {
		if condition := ruleCondition(e, ""); condition != "" {
			operands = append(operands, "("+condition+")")
		}
	}
	switch len(operands) {
	case 0:
		return ""
	case 1:
		return operands[0]
	}
	return "(OR,(" + strings.Join(operands, ",") + "))"
}

// ruleCondition is the entry as a mihomo rule routing to target, or, with no
// target, as an operand of a logic rule. The core runs routing.Profile.Validate
// first, so no domain value here holds a comma that would split its line or a
// parenthesis that would split a logic rule, and no geo code is one mihomo
// cannot look up.
func ruleCondition(e routing.Entry, target string) string {
	withTarget := func(head, param string) string {
		parts := []string{head}
		if target != "" {
			parts = append(parts, target)
		}
		if param != "" {
			parts = append(parts, param)
		}
		return strings.Join(parts, ",")
	}
	switch e.Kind {
	case routing.KindGeoSite:
		return withTarget("GEOSITE,"+e.Value, "")
	case routing.KindGeoIP:
		return withTarget("GEOIP,"+e.Value, "no-resolve")
	case routing.KindDomainSuffix:
		return withTarget("DOMAIN-SUFFIX,"+e.Value, "")
	case routing.KindDomainFull:
		return withTarget("DOMAIN,"+e.Value, "")
	case routing.KindDomainKeyword:
		return withTarget("DOMAIN-KEYWORD,"+e.Value, "")
	case routing.KindDomainRegex:
		return withTarget("DOMAIN-REGEX,"+e.Value, "")
	case routing.KindIPCIDR:
		return withTarget("IP-CIDR,"+routing.NormalizeCIDR(e.Value), "no-resolve")
	case routing.KindProcess:
		return withTarget(processCondition(e.Value), "")
	}
	return ""
}

// processCondition: PROCESS-NAME reads its value from one comma-separated
// field, so a name holding a comma (legal on Windows) rides
// PROCESS-NAME-REGEX, which rejoins its fields. Spaces are spelled \x20
// because mihomo trims each field. Both forms match the whole name,
// case-insensitively.
func processCondition(name string) string {
	if !strings.Contains(name, ",") {
		return "PROCESS-NAME," + name
	}
	pattern := "^" + strings.ReplaceAll(regexp.QuoteMeta(name), " ", `\x20`) + "$"
	return "PROCESS-NAME-REGEX," + pattern
}

// Strategies mihomo accepts (besides "" = url-test default); the plugin gates on
// this before calling the core.
var Strategies = []string{"url-test", "fallback", "load-balance", "load-balance-hash"}

// NormalizeStrategy resolves the aliases callers may pass ("" = default,
// round-robin/consistent-hashing for the load-balance variants) to one of
// [Strategies]; ok is false for anything else.
func NormalizeStrategy(strategy string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case "", "url-test":
		return "url-test", true
	case "fallback":
		return "fallback", true
	case "load-balance", "round-robin":
		return "load-balance", true
	case "load-balance-hash", "consistent-hashing":
		return "load-balance-hash", true
	default:
		return "", false
	}
}

func balancerGroup(name string, members []string, strategy, probe string) (map[string]any, error) {
	if strings.TrimSpace(probe) == "" {
		probe = probeURL
	}
	g := map[string]any{
		"name":     name,
		"proxies":  members,
		"url":      probe,
		"interval": 300,
	}
	normalized, ok := NormalizeStrategy(strategy)
	if !ok {
		return nil, fmt.Errorf("unknown mihomo balancer strategy %q", strategy)
	}
	switch normalized {
	case "load-balance":
		g["type"] = "load-balance"
		g["strategy"] = "round-robin"
	case "load-balance-hash":
		g["type"] = "load-balance"
		g["strategy"] = "consistent-hashing"
	default:
		g["type"] = normalized
	}
	return g, nil
}

// applyAnsweredDNS is mihomo's resolver answering the apps' :53 an inbound
// hands it: the native TUN's hijack, or the bridge's. Fake-ip answers A and
// AAAA from the pool in fakeRange; the names kept off it by the filter, and
// every other record type, go upstream as with fake-ip off.
// mihomo parses tls://, https://, quic://, tcp:// and plain natively.
func applyAnsweredDNS(raw *config.RawConfig, dns dnsconfig.Config, prof routing.Profile, target, fakeRange string) {
	raw.DNS.Enable = true
	raw.DNS.FakeIPFilter = dns.NormalizedFilter()
	direct := dns.NormalizedDirectServers()
	// DIRECT dials a flow's name through direct-nameserver: a direct flow is
	// seen on the way anyway, so its name may resolve plain, through the
	// general resolvers where no direct ones are named.
	raw.DNS.DirectNameServer = direct
	if len(direct) == 0 {
		raw.DNS.DirectNameServer = dns.NormalizedServers(dnsconfig.DefaultResolver)
	}
	raw.DNS.DefaultNameserver = bootstrapResolvers(dns.NormalizedServers(dnsconfig.DefaultResolver), direct)
	if dns.FakeIP() {
		raw.DNS.EnhancedMode = C.DNSFakeIP
		raw.DNS.FakeIPRange = fakeRange
	} else {
		raw.DNS.EnhancedMode = C.DNSNormal
	}
	routeQueries(raw, dns, prof, target)
}

// dns is the intent a session's resolver reads, whichever inbound carries it.
func (in Inbound) dns() dnsconfig.Config {
	if in.Tun != nil {
		return in.Tun.DNS
	}
	return in.DNS
}

// routeQueries places the resolvers for the queries that go upstream: every
// one with fake-ip off, the filter's names and the record types the pool does
// not answer with it on. A query travels as its flow would: through the
// target where the catch-all proxies, plain where it is direct, and a name a
// tier sends the other way takes the other resolvers by policy. mihomo
// answers a name from its deepest suffix in the policy, not the first listed,
// so a name under an earlier tier's broader suffix is not listed: the earlier
// rule decides its query as it decides its flow. A direct name with no direct
// resolvers named stays on the proxied path in proxy-all. The target's own
// address resolves plain: that query cannot travel through it.
func routeQueries(raw *config.RawConfig, dns dnsconfig.Config, prof routing.Profile, target string) {
	general := dns.NormalizedServers(dnsconfig.DefaultResolver)
	through := make([]string, len(general))
	for i, server := range general {
		// A bare IPv6 address needs its brackets once a fragment follows.
		if ip, err := netip.ParseAddr(server); err == nil && !ip.Is4() {
			server = "[" + server + "]"
		}
		through[i] = server + "#" + target
	}
	direct := dns.NormalizedDirectServers()
	raw.DNS.ProxyServerNameserver = general

	var plain []string
	if prof.ResolvedMode() == routing.ModeDirectAll {
		plain = general
		if len(direct) > 0 {
			plain = direct
		}
		raw.DNS.NameServer = plain
	} else {
		plain = direct
		raw.DNS.NameServer = through
	}
	policy := orderedmap.New[string, any]()
	var suffixes []string
	for _, tier := range prof.Tiers {
		for _, e := range tier.Entries() {
			key, ok := policyKey(e)
			if !ok {
				continue
			}
			if _, set := policy.Get(key); set || underSuffix(key, suffixes) {
				continue
			}
			if e.Kind == routing.KindDomainSuffix {
				suffixes = append(suffixes, e.Value)
			}
			switch e.Target {
			case routing.TargetDirect:
				if len(plain) > 0 {
					policy.Set(key, plain)
				}
			case routing.TargetProxy, routing.TargetRoute:
				// A route's query takes the main target's tunnel, not the
				// route's own.
				policy.Set(key, through)
			case routing.TargetBlock:
				// Refused here, so the query is never sent on.
				policy.Set(key, []string{"rcode://refused"})
			}
		}
	}
	if policy.Len() > 0 {
		raw.DNS.NameServerPolicy = policy
	}
}

// underSuffix says whether a policy key names a domain under one of the
// suffixes, or one of them.
func underSuffix(key string, suffixes []string) bool {
	name, ok := strings.CutPrefix(key, "+.")
	if !ok {
		name = key
	}
	for _, suffix := range suffixes {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return true
		}
	}
	return false
}

// OutboundResolvers are the resolvers a WireGuard outbound of the session
// looks names up with, each dialled through that outbound.
func OutboundResolvers(in Inbound) []string {
	return in.dns().NormalizedServers(dnsconfig.DefaultResolver)
}

// ResolvesNamesLocally reports whether the pool holds an outbound that finds a
// name's address itself, as WireGuard and AmneziaWG do. Every other outbound
// sends the name to its server.
func ResolvesNamesLocally(links []string) bool {
	for _, link := range links {
		if awgconfig.IsLink(strings.TrimSpace(link)) {
			return true
		}
	}
	return false
}

// policyKey is an entry's name in mihomo's nameserver-policy form: a suffix as
// "+.name", an exact name as itself, a geosite list by its code. A keyword or
// a regular expression has no form there and an address matches no query, so
// names under those resolve as the catch-all does.
func policyKey(e routing.Entry) (string, bool) {
	switch e.Kind {
	case routing.KindDomainSuffix:
		return "+." + e.Value, true
	case routing.KindDomainFull:
		return e.Value, true
	case routing.KindGeoSite:
		return "geosite:" + e.Value, true
	}
	return "", false
}

// bootstrapResolvers find the address of a resolver given by name: the
// session's resolvers that are addresses already, else the default one. mihomo
// takes addresses only here, and its own default is four it chose.
func bootstrapResolvers(general, direct []string) []string {
	var out []string
	for _, server := range append(append([]string{}, general...), direct...) {
		if net.ParseIP(resolverHost(server)) != nil {
			out = append(out, server)
		}
	}
	if len(out) == 0 {
		out = []string{dnsconfig.DefaultResolver}
	}
	return out
}

// resolverHost is the address a resolver is dialed at: the host of a URL,
// or a plain entry without its port.
func resolverHost(server string) string {
	if dnsconfig.Scheme(server) != "" {
		u, err := url.Parse(server)
		if err != nil {
			return ""
		}
		return u.Hostname()
	}
	if host, _, err := net.SplitHostPort(server); err == nil {
		return host
	}
	return server
}

// policyGeoRules names the geosite lists a nameserver policy reads, as the
// rule lines checkGeoAssets reads.
func policyGeoRules(raw *config.RawConfig) []string {
	if raw.DNS.NameServerPolicy == nil {
		return nil
	}
	var rules []string
	for pair := raw.DNS.NameServerPolicy.Oldest(); pair != nil; pair = pair.Next() {
		if code, ok := strings.CutPrefix(pair.Key, "geosite:"); ok {
			rules = append(rules, "GEOSITE,"+code)
		}
	}
	return rules
}

// applyHosts fills mihomo's top-level hosts table (use-hosts defaults true).
// It runs outside the DNS appliers because mihomo publishes hosts through its
// resolver even with the DNS server off - proxy mode included.
func applyHosts(raw *config.RawConfig, dns dnsconfig.Config) {
	for k, v := range dns.NormalizedHosts() {
		raw.Hosts[k] = v
	}
}

// gVisor is the only stack that works uniformly across Android/Windows/Linux here.
func applyTun(raw *config.RawConfig, t *TunInbound, prof routing.Profile, target string) {
	mtu := t.MTU
	if mtu <= 0 {
		mtu = 1420
	}
	raw.Tun.Enable = true
	raw.Tun.Stack = C.TunGvisor
	raw.Tun.DNSHijack = []string{"any:53"}
	raw.Tun.MTU = uint32(mtu)
	// mihomo defaults to 1, one goroutine for all inbound packets; 0 lets gVisor
	// run one per processor on Linux and Android, as the tunnel is tested with.
	raw.Tun.ProcessorsPerChannel = 0
	// mihomo forwards an echo request by opening its own ICMP socket, which the
	// platform keeps outside the tunnel, so the echo would leave from the device's
	// own address under no rule. The stack drops it instead, as the tun2socks
	// bridge does.
	raw.Tun.DisableICMPForwarding = true
	if t.UDPTimeoutSec > 0 {
		raw.Tun.UDPTimeout = int64(t.UDPTimeoutSec)
	}

	if t.FileDescriptor > 0 {
		// Android. AutoRoute/AutoDetectInterface MUST stay off: either one makes
		// sing-tun open a netlink socket, which SELinux bans for unprivileged
		// apps and the TUN fails. VpnService already routes and excludes us.
		raw.Tun.FileDescriptor = t.FileDescriptor
		raw.Tun.AutoRoute = false
		raw.Tun.AutoDetectInterface = false
	} else {
		raw.Tun.Device = t.Device
		raw.Tun.AutoRoute = true
		raw.Tun.AutoDetectInterface = true
		raw.Tun.StrictRoute = t.StrictRoute
		raw.Tun.RouteAddress = t.RouteAddress
		if len(t.RouteAddress) == 0 && prof.LocalNetworks {
			// Left off the TUN's routes, local networks take the physical
			// adapter's default.
			for _, cidr := range routing.LocalNetworkTunBypass {
				raw.Tun.RouteExcludeAddress = append(raw.Tun.RouteExcludeAddress, netip.MustParsePrefix(cidr))
			}
		}
		// sing-tun then gives the adapter its own DNS address, where the hijack
		// answers, and the lowest interface metric, so Windows asks it first.
		raw.Tun.DNSMode = "hijack"
	}

	// AAAA is answered unless the caller turned IPv6 off; without it a name
	// resolves to IPv6 only for literals.
	raw.DNS.IPv6 = !t.DNS.DisableIPv6
	applyAnsweredDNS(raw, t.DNS, prof, target, fakeIPRange)
	if t.DNS.FakeIP() && raw.DNS.IPv6 {
		raw.DNS.FakeIPRange6 = fakeIPRange6
	}
}

func applyProxyFingerprint(proxy map[string]any, fp string) {
	fp = strings.TrimSpace(fp)
	if fp == "" || !ValidFingerprint(fp) {
		return
	}
	switch proxy["type"] {
	case "vless", "vmess", "trojan", "anytls":
		proxy["client-fingerprint"] = fp
	}
}

// These adapters build the verifier at dial time, not in ParseProxy.
func validateCertPin(p map[string]any) error {
	if pin, _ := p["fingerprint"].(string); pin != "" {
		hash, err := hex.DecodeString(strings.TrimSpace(strings.ReplaceAll(pin, ":", "")))
		if err != nil || len(hash) != sha256.Size {
			return linkverdict.New(linkverdict.Invalid, "invalid TLS certificate pin")
		}
	}
	return nil
}

func ProxyMapFromLink(link string) (map[string]any, error) {
	return standaloneProxyMap(link, "")
}

func standaloneProxyMap(link, fingerprint string) (map[string]any, error) {
	return proxyFromLink(strings.TrimSpace(link), "probe", []string{dnsconfig.DefaultResolver}, fingerprint)
}

// proxyFromLink is one link as mihomo's proxy map, with resolvers of its own
// where its outbound looks names up itself.
func proxyFromLink(link, name string, resolvers []string, fingerprint string) (map[string]any, error) {
	proxy, err := linkProxy(link, name)
	if err != nil {
		return nil, err
	}
	applyProxyFingerprint(proxy, fingerprint)
	if err := validateProxyTLS(proxy); err != nil {
		return nil, err
	}
	resolveInsideTunnel(proxy, resolvers)
	return proxy, nil
}

// resolveInsideTunnel keeps a WireGuard outbound's lookups inside its tunnel.
// Any other outbound sends the name to its server; a WireGuard one has to
// find the address itself, and without resolvers of its own it asks mihomo's
// default resolver, which dials from the device's own address. The outbound
// takes no bootstrap resolvers, so one of these given by name is found
// through the system resolver, from the device, unless a hosts entry pins
// it.
func resolveInsideTunnel(proxy map[string]any, resolvers []string) {
	if proxy["type"] != "wireguard" {
		return
	}
	proxy["remote-dns-resolve"] = true
	proxy["dns"] = resolvers
}

func linkProxy(link, name string) (map[string]any, error) {
	lower := strings.ToLower(link)
	switch {
	case link == "":
		return nil, linkverdict.New(linkverdict.Malformed, "missing link")
	case strings.HasPrefix(lower, "vless://"):
		return vlessProxy(link, name)
	case strings.HasPrefix(lower, "ss://"):
		return ssProxy(link, name)
	case strings.HasPrefix(lower, "trojan://"):
		return trojanProxy(link, name)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return hysteria2Proxy(link, name)
	case strings.HasPrefix(lower, "tuic://"):
		return tuicProxy(link, name)
	case strings.HasPrefix(lower, "anytls://"):
		return anytlsProxy(link, name)
	case vmesslink.IsLink(link):
		return vmessProxy(link, name)
	case proxylink.Protocol(link) == proxylink.Socks:
		return socksProxy(link, name)
	case proxylink.Protocol(link) == proxylink.HTTP:
		return nil, errHTTPProxyOnMihomo
	case awgconfig.IsLink(link):
		return wireguardProxy(link, name)
	default:
		return nil, linkverdict.New(linkverdict.Protocol, "unsupported link scheme")
	}
}

// Target is the proxy, or the balancer group over several, that proxied
// traffic goes to.
func Target(links []string) string {
	names := ProxyNames(links)
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return GroupTag
}

// Names mihomo's parser defines in every config (config.parseProxies), plus
// the balancer group. A proxy taking one of the outbounds' names fails the
// start; one named GLOBAL is replaced by mihomo's selector, which picks DIRECT.
var reservedNames = []string{
	"DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL",
	// Where a nameserver names its proxy, RULES means "follow the rules".
	"RULES",
	GroupTag,
}

// Must match BuildConfig's naming exactly - callers map the group's Now()
// back to a link index through it.
func ProxyNames(links []string) []string {
	var names []string
	used := make(map[string]bool, len(reservedNames))
	for _, name := range reservedNames {
		used[name] = true
	}
	for i, link := range links {
		trimmed := strings.TrimSpace(link)
		if trimmed == "" {
			continue
		}
		names = append(names, uniqueName(linkName(trimmed, i), used))
	}
	return names
}

func linkName(link string, idx int) string {
	var frag string
	if awgconfig.IsLink(link) {
		frag = awgconfig.LinkName(link)
	} else if vmesslink.IsLink(link) {
		// ps is written as is; '+' is a plus there.
		l, _ := vmesslink.Parse(link)
		if name := strings.TrimSpace(dropUnsafeNameRunes(l.Name)); name != "" {
			return name
		}
		return fmt.Sprintf("proxy-%d", idx)
	} else if u, err := url.Parse(link); err == nil {
		frag = u.Fragment // url.Parse already %-decodes
	}
	if frag = sanitizeName(frag); frag != "" {
		return frag
	}
	return fmt.Sprintf("proxy-%d", idx)
}

// '+' means space in v2rayN-style remarks (url.Parse leaves it undecoded).
func sanitizeName(s string) string {
	return strings.TrimSpace(dropUnsafeNameRunes(strings.ReplaceAll(s, "+", " ")))
}

// A comma would break a rule line, and a nameserver names the proxy it
// dials through in a URL fragment, where '&' and '=' are separators and '%'
// an escape: with one of these the query dials plain or binds to an
// interface of that name. Spaces, pipes and emoji are fine as proxy names.
func dropUnsafeNameRunes(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(",&=%", r) {
			return ' '
		}
		return r
	}, s)
}

// mihomo requires unique proxy names.
func uniqueName(name string, used map[string]bool) string {
	candidate := name
	for n := 2; used[candidate]; n++ {
		candidate = fmt.Sprintf("%s (%d)", name, n)
	}
	used[candidate] = true
	return candidate
}

func vlessProxy(link, name string) (map[string]any, error) {
	u, err := parseShareLink(link, "vless")
	if err != nil {
		return nil, err
	}
	port, err := linkPort(u.Port())
	if err != nil {
		return nil, err
	}
	if u.User.Username() == "" {
		return nil, linkverdict.New(linkverdict.Malformed, "missing VLESS user ID")
	}
	q := sharelink.ParseQuery(u.RawQuery)
	network := strings.ToLower(strings.TrimSpace(q.Get("type")))
	switch network {
	case "":
		network = "tcp"
	case "splithttp":
		network = "xhttp"
	case "tcp", "raw", "ws", "httpupgrade", "http", "h2", "grpc", "xhttp":
	default:
		return nil, linkverdict.New(linkverdict.Unsupported, "unsupported VLESS transport")
	}

	p := map[string]any{
		"name":    name,
		"type":    "vless",
		"server":  u.Hostname(),
		"port":    port,
		"uuid":    u.User.Username(),
		"udp":     true,
		"network": network,
	}
	if flow := q.Get("flow"); flow != "" {
		p["flow"] = flow
	}
	encryption, err := vlessencryption.Normalize(q.Get("encryption"))
	if err != nil {
		return nil, linkverdict.Wrap(linkverdict.Invalid, "invalid VLESS encryption", err)
	}
	if encryption != vlessencryption.None {
		p["encryption"] = encryption
	}

	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	switch security {
	case "tls":
		applyTLS(p, q)
		if err := applyCertChecks(p, q); err != nil {
			return nil, err
		}
	case "reality":
		if strings.TrimSpace(q.Get("pbk")) == "" {
			return nil, linkverdict.New(linkverdict.Invalid, "missing public key for VLESS REALITY")
		}
		switch network {
		case "tcp", "raw", "grpc", "xhttp", "h2", "http":
		default:
			return nil, linkverdict.New(linkverdict.Unsupported, "unsupported transport for VLESS REALITY")
		}
		applyTLS(p, q)
		applyRealityOpts(p, q)
	case "", "none":
	default:
		return nil, linkverdict.New(linkverdict.Unsupported, "unsupported VLESS security")
	}

	switch network {
	case "ws", "httpupgrade":
		ws := map[string]any{}
		if path := q.Get("path"); path != "" {
			ws["path"] = path
		}
		if host := q.Get("host"); host != "" {
			ws["headers"] = map[string]any{"Host": host}
		}
		if network == "httpupgrade" {
			ws["v2ray-http-upgrade"] = true
			p["network"] = "ws"
		}
		p["ws-opts"] = ws
	case "grpc":
		if svc := q.Get("serviceName"); svc != "" {
			p["grpc-opts"] = map[string]any{"grpc-service-name": svc}
		}
	case "xhttp":
		xh, err := vlessXHTTPOptions(q, p)
		if err != nil {
			return nil, fmt.Errorf("vless: %w", err)
		}
		p["xhttp-opts"] = xh
	}

	return p, nil
}

func applyRealityOpts(p map[string]any, q url.Values) {
	reality := map[string]any{}
	if pbk := q.Get("pbk"); pbk != "" {
		reality["public-key"] = pbk
	}
	if sid := q.Get("sid"); sid != "" {
		reality["short-id"] = sid
	}
	p["reality-opts"] = reality
}

func applyTLS(p map[string]any, q url.Values) {
	p["tls"] = true
	if sni := q.Get("sni"); sni != "" {
		p["servername"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		p["client-fingerprint"] = fp
	}
	if alpn := q.Get("alpn"); alpn != "" {
		p["alpn"] = strings.Split(alpn, ",")
	}
}

func trojanProxy(link, name string) (map[string]any, error) {
	u, err := parseShareLink(link, "trojan")
	if err != nil {
		return nil, err
	}
	port, err := linkPort(u.Port())
	if err != nil {
		return nil, err
	}
	if u.User.Username() == "" {
		return nil, linkverdict.New(linkverdict.Malformed, "missing Trojan password")
	}
	q := sharelink.ParseQuery(u.RawQuery)
	p := map[string]any{
		"name":     name,
		"type":     "trojan",
		"server":   u.Hostname(),
		"port":     port,
		"password": u.User.Username(),
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		p["client-fingerprint"] = fp
	}
	if alpn := q.Get("alpn"); alpn != "" {
		p["alpn"] = strings.Split(alpn, ",")
	}
	if err := applyCertChecks(p, q); err != nil {
		return nil, err
	}
	if err := applyTrojanReality(p, q); err != nil {
		return nil, err
	}
	if err := applyTrojanTransport(p, q); err != nil {
		return nil, err
	}
	return p, nil
}

// mihomo's Trojan carries REALITY as reality-opts with the public key and the
// short id. Without a public key mihomo dials plain TLS, and it has no option
// for a spider path, so a link that lacks the key or names one fails.
func applyTrojanReality(p map[string]any, q url.Values) error {
	if strings.ToLower(strings.TrimSpace(q.Get("security"))) != "reality" {
		return nil
	}
	if strings.TrimSpace(q.Get("pbk")) == "" {
		return linkverdict.New(linkverdict.Invalid, "missing public key for Trojan REALITY")
	}
	// mihomo's Trojan dials REALITY only on plain TCP and gRPC; its WebSocket
	// branch dials ordinary TLS.
	switch network := strings.ToLower(strings.TrimSpace(q.Get("type"))); network {
	case "tcp", "raw", "", "grpc":
	default:
		return linkverdict.New(linkverdict.Unsupported, "unsupported transport for Trojan REALITY")
	}
	if q.Get("spx") != "" {
		return linkverdict.New(linkverdict.Unsupported, "cannot use a spider path with Trojan REALITY")
	}
	applyRealityOpts(p, q)
	return nil
}

// mihomo's Trojan outbound runs over plain TCP, WebSocket (HTTPUpgrade as its
// option) and gRPC. A transport or HTTP header it lacks fails the link: run as
// plain TCP it would connect to nothing the server speaks.
func applyTrojanTransport(p map[string]any, q url.Values) error {
	network := strings.ToLower(strings.TrimSpace(q.Get("type")))
	switch network {
	case "tcp", "raw", "":
		if header := strings.ToLower(strings.TrimSpace(q.Get("headerType"))); header != "" && header != "none" {
			return linkverdict.New(linkverdict.Unsupported, "unsupported Trojan TCP header")
		}
	case "ws", "websocket", "httpupgrade":
		p["network"] = "ws"
		opts := map[string]any{}
		if path := q.Get("path"); path != "" {
			opts["path"] = path
		}
		if host := q.Get("host"); host != "" {
			opts["headers"] = map[string]any{"Host": host}
		}
		if network == "httpupgrade" {
			opts["v2ray-http-upgrade"] = true
		}
		p["ws-opts"] = opts
	case "grpc":
		p["network"] = "grpc"
		p["grpc-opts"] = map[string]any{"grpc-service-name": q.Get("serviceName")}
	default:
		return linkverdict.New(linkverdict.Unsupported, "unsupported Trojan transport")
	}
	return nil
}

func hysteria2Proxy(link, name string) (map[string]any, error) {
	normalized, portSpec, err := normalizeHy2Link(link)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return nil, linkverdict.Wrap(linkverdict.Malformed, "malformed Hysteria2 link", logfmt.WithoutURL(err))
	}
	host := u.Hostname()
	if host == "" {
		return nil, linkverdict.New(linkverdict.Malformed, "missing Hysteria2 server host")
	}
	port, ports, err := hy2Ports(portSpec)
	if err != nil {
		return nil, err
	}

	password := ""
	if u.User != nil {
		password = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			password = password + ":" + pass
		}
	}

	p := map[string]any{
		"name":     name,
		"type":     "hysteria2",
		"server":   host,
		"password": password,
	}
	if ports != "" {
		// mihomo ignores port when ports is set, but some builds still require port.
		p["ports"] = ports
		p["port"] = port
	} else {
		p["port"] = port
	}

	q := sharelink.ParseQuery(u.RawQuery)
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if obfs := q.Get("obfs"); obfs != "" {
		p["obfs"] = obfs
		if op := q.Get("obfs-password"); op != "" {
			p["obfs-password"] = op
		}
	}
	if v := q.Get("obfs-min-packet-size"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			p["obfs-min-packet-size"] = n
		}
	}
	if v := q.Get("obfs-max-packet-size"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			p["obfs-max-packet-size"] = n
		}
	}
	switch strings.ToLower(q.Get("insecure")) {
	case "1", "true":
		p["skip-cert-verify"] = true
	}
	if pin := q.Get("pinSHA256"); pin != "" {
		p["fingerprint"] = pin
	}
	if alpn := q.Get("alpn"); alpn != "" {
		parts := strings.Split(alpn, ",")
		out := make([]string, 0, len(parts))
		for _, a := range parts {
			if a = strings.TrimSpace(a); a != "" {
				out = append(out, a)
			}
		}
		if len(out) > 0 {
			p["alpn"] = out
		}
	}
	if up := strings.TrimSpace(q.Get("up")); up != "" {
		p["up"] = up
	}
	if down := strings.TrimSpace(q.Get("down")); down != "" {
		p["down"] = down
	}
	if hop := strings.TrimSpace(q.Get("hop-interval")); hop != "" {
		p["hop-interval"] = hop
	}
	return p, nil
}

// url.Parse rejects hopping ports — rewrite to the first port, return the original spec.
func normalizeHy2Link(link string) (normalized, portSpec string, err error) {
	schemeIdx := strings.Index(link, "://")
	if schemeIdx < 0 {
		return "", "", linkverdict.New(linkverdict.Malformed, "missing Hysteria2 scheme")
	}
	prefix := link[:schemeIdx+3]
	rest := link[schemeIdx+3:]

	end := len(rest)
	for _, sep := range []byte{'?', '#', '/'} {
		if i := strings.IndexByte(rest, sep); i >= 0 && i < end {
			end = i
		}
	}
	authority, suffix := rest[:end], rest[end:]

	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo = authority[:at]
		hostport = authority[at+1:]
	}

	host, portSpec := hy2SplitHostPort(hostport)
	if host == "" {
		return "", "", linkverdict.New(linkverdict.Malformed, "missing Hysteria2 server host")
	}
	firstPort := "443"
	if portSpec != "" {
		first := portSpec
		if i := strings.IndexAny(portSpec, ",-"); i >= 0 {
			first = portSpec[:i]
		}
		if first != "" {
			firstPort = first
		}
	} else {
		portSpec = ""
	}

	var b strings.Builder
	b.WriteString(prefix)
	if userinfo != "" {
		b.WriteString(userinfo)
		b.WriteByte('@')
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		b.WriteByte('[')
		b.WriteString(host)
		b.WriteByte(']')
	} else {
		b.WriteString(host)
	}
	b.WriteByte(':')
	b.WriteString(firstPort)
	b.WriteString(suffix)
	return b.String(), portSpec, nil
}

func hy2SplitHostPort(hostport string) (host, portSpec string) {
	if hostport == "" {
		return "", ""
	}
	if strings.HasPrefix(hostport, "[") {
		if i := strings.Index(hostport, "]:"); i >= 0 {
			return hostport[:i+1], hostport[i+2:]
		}
		return hostport, ""
	}
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		return hostport[:i], hostport[i+1:]
	}
	return hostport, ""
}

// Empty → 443; hopping → ports + first as port.
func hy2Ports(portSpec string) (port int, ports string, err error) {
	portSpec = strings.TrimSpace(portSpec)
	if portSpec == "" {
		return 443, "", nil
	}
	if n, err := strconv.Atoi(portSpec); err == nil {
		if n <= 0 || n > 65535 {
			return 0, "", linkverdict.New(linkverdict.Invalid, "invalid Hysteria2 port: expected a number from 1 to 65535")
		}
		return n, "", nil
	}
	first := portSpec
	if i := strings.IndexAny(portSpec, ",-"); i >= 0 {
		first = portSpec[:i]
	}
	n, err := strconv.Atoi(first)
	if err != nil || n <= 0 || n > 65535 {
		return 0, "", linkverdict.New(linkverdict.Invalid, "invalid Hysteria2 port range")
	}
	return n, portSpec, nil
}

// AWG over mihomo's wireguard outbound (amnezia-wg-option). Keys stay base64
// (mihomo decodes them); h1-h4 / i1-i5 pass as strings so AWG 2.0 ranges and
// the i1 CPS blob survive verbatim.
func wireguardProxy(link, name string) (map[string]any, error) {
	ini, err := awgconfig.NormalizeToINI(link)
	if err != nil {
		return nil, linkverdict.Wrap(linkverdict.Malformed, "malformed WireGuard configuration", err)
	}
	iface, peers := awgconfig.ParseINI(ini)
	if len(peers) == 0 {
		return nil, linkverdict.New(linkverdict.Malformed, "missing peer in WireGuard configuration")
	}
	if iface["privatekey"] == "" {
		return nil, linkverdict.New(linkverdict.Malformed, "missing WireGuard private key")
	}
	if _, ok := decodeWireGuardKey(iface["privatekey"]); !ok {
		return nil, linkverdict.New(linkverdict.Invalid, "invalid WireGuard private key")
	}
	wgPeers := make([]wireguardPeer, len(peers))
	for i, peer := range peers {
		wgPeers[i], err = readWireGuardPeer(peer, len(peers) > 1)
		if err != nil {
			if len(peers) > 1 {
				return nil, fmt.Errorf("awg peer %d: %w", i+1, err)
			}
			return nil, err
		}
	}
	seenKeys := map[string]bool{}
	for i, peer := range wgPeers {
		id, ok := decodeWireGuardKey(peer.publicKey)
		if !ok {
			return nil, fmt.Errorf("awg peer %d: %w", i+1, linkverdict.New(linkverdict.Invalid, "invalid WireGuard peer public key"))
		}
		if peer.presharedKey != "" {
			if _, ok := decodeWireGuardKey(peer.presharedKey); !ok {
				return nil, fmt.Errorf("awg peer %d: %w", i+1, linkverdict.New(linkverdict.Invalid, "invalid WireGuard peer pre-shared key"))
			}
		}
		if seenKeys[id] {
			return nil, fmt.Errorf("awg peer %d: %w", i+1, linkverdict.New(linkverdict.Invalid, "repeated WireGuard peer public key"))
		}
		seenKeys[id] = true
	}
	first := wgPeers[awgconfig.PrimaryPeer(peers)]

	p := map[string]any{
		"name":        name,
		"type":        "wireguard",
		"server":      first.host,
		"port":        first.port,
		"private-key": iface["privatekey"],
		"udp":         true,
		// mihomo's default here is its own mips stack; gVisor is the one the
		// rest of the core runs and the one this path is tested on.
		"ip-stack": map[string]any{"mode": "gvisor"},
	}
	if v4, v6 := splitWGAddresses(iface["address"]); v4 != "" || v6 != "" {
		if v4 != "" {
			p["ip"] = v4
		}
		if v6 != "" {
			p["ipv6"] = v6
		}
	}
	if len(wgPeers) == 1 {
		p["public-key"] = first.publicKey
		if first.presharedKey != "" {
			p["pre-shared-key"] = first.presharedKey
		}
		if first.reserved != nil {
			p["reserved"] = first.reserved
		}
		p["allowed-ips"] = first.allowedIPs
	} else {
		list := make([]map[string]any, len(wgPeers))
		for i, peer := range wgPeers {
			entry := map[string]any{
				"server":      peer.host,
				"port":        peer.port,
				"public-key":  peer.publicKey,
				"allowed-ips": peer.allowedIPs,
			}
			if peer.presharedKey != "" {
				entry["pre-shared-key"] = peer.presharedKey
			}
			if peer.reserved != nil {
				entry["reserved"] = peer.reserved
			}
			list[i] = entry
		}
		p["peers"] = list
	}
	if mtu, err := strconv.Atoi(iface["mtu"]); err == nil && mtu > 0 {
		p["mtu"] = mtu
	}
	// mihomo takes one keepalive for the whole outbound, and one interval of an
	// AWG 3.x range; it gets the shortest across the peers and the range, which
	// keeps every NAT mapping alive as well as any value they hold.
	var keepalive int64
	for _, peer := range wgPeers {
		if peer.keepalive > 0 && (keepalive == 0 || peer.keepalive < keepalive) {
			keepalive = peer.keepalive
		}
	}

	awgOpt, err := amneziaOption(iface)
	if err != nil {
		return nil, linkverdict.Wrap(linkverdict.Invalid, "invalid AmneziaWG options", err)
	}
	maxKeepalive := int64(math.MaxUint16)
	if awgOpt["version"] == 3 {
		maxKeepalive = min(int64(math.MaxUint32), int64(math.MaxInt))
	}
	if keepalive > maxKeepalive {
		return nil, linkverdict.New(linkverdict.Invalid, "invalid WireGuard persistent keepalive")
	}
	if keepalive > 0 {
		p["persistent-keepalive"] = int(keepalive)
	}
	if len(awgOpt) > 0 {
		p["amnezia-wg-option"] = awgOpt
	}

	return p, nil
}

// Mihomo decodes base64 at build time but the device enforces key size at dial.
func decodeWireGuardKey(raw string) (string, bool) {
	key, err := base64.StdEncoding.DecodeString(raw)
	return string(key), err == nil && len(key) == 32
}

// wireguardPeer is one [Peer] as mihomo's wireguard outbound takes it.
type wireguardPeer struct {
	host, publicKey, presharedKey string
	port                          int
	keepalive                     int64
	reserved                      []int
	allowedIPs                    []string
}

// readWireGuardPeer reads a [Peer]. Several peers each need AllowedIPs: a
// default of everything would overlap, and which peer carries a flow would
// then be a guess.
func readWireGuardPeer(peer map[string]string, several bool) (wireguardPeer, error) {
	var w wireguardPeer
	host, portStr, err := net.SplitHostPort(peer["endpoint"])
	if err != nil {
		return w, linkverdict.Wrap(linkverdict.Malformed, "malformed WireGuard peer endpoint", err)
	}
	port, err := linkPort(portStr)
	if err != nil {
		return w, fmt.Errorf("awg endpoint port: %w", err)
	}
	if host == "" {
		return w, linkverdict.New(linkverdict.Malformed, "missing WireGuard peer host")
	}
	if peer["publickey"] == "" {
		return w, linkverdict.New(linkverdict.Malformed, "missing WireGuard peer public key")
	}
	w.host, w.port, w.publicKey, w.presharedKey = host, port, peer["publickey"], peer["presharedkey"]
	if v := peer["reserved"]; v != "" {
		b, err := awgconfig.ReservedBytes(v)
		if err != nil {
			return w, linkverdict.Wrap(linkverdict.Invalid, "invalid WireGuard reserved bytes", err)
		}
		if b != [3]byte{} {
			w.reserved = []int{int(b[0]), int(b[1]), int(b[2])}
		}
	}
	w.allowedIPs = splitCSV(peer["allowedips"])
	if len(w.allowedIPs) == 0 {
		if several {
			return w, linkverdict.New(linkverdict.Malformed, "missing WireGuard peer AllowedIPs")
		}
		w.allowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	// Mihomo derives the single peer's routes from the local address families.
	if several {
		for _, prefix := range w.allowedIPs {
			if _, err := netip.ParsePrefix(strings.TrimPrefix(prefix, "-")); err != nil {
				return w, linkverdict.New(linkverdict.Invalid, "invalid WireGuard peer AllowedIPs")
			}
		}
	}
	raw, _, _ := strings.Cut(peer["persistentkeepalive"], "#")
	if raw = strings.TrimSpace(raw); raw != "" && !strings.EqualFold(raw, "off") {
		w.keepalive, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			low, high, ranged := strings.Cut(raw, "-")
			low = strings.TrimPrefix(strings.TrimSpace(low), "+")
			if !ranged || awgconfig.CheckRange(low+"-"+strings.TrimSpace(high)) != nil {
				return w, linkverdict.New(linkverdict.Invalid, "invalid WireGuard persistent keepalive")
			}
			w.keepalive, _ = strconv.ParseInt(low, 10, 64)
		}
		if w.keepalive < 0 || w.keepalive > math.MaxUint32 {
			return w, linkverdict.New(linkverdict.Invalid, "invalid WireGuard persistent keepalive")
		}
	}
	return w, nil
}

// awgInt reads a whole-number AWG option. A value that is not one fails the
// config: dropping it would weaken the obfuscation unannounced.
func awgInt(iface map[string]string, key string) (int, bool, error) {
	v := iface[key]
	if v == "" {
		return 0, false, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, false, fmt.Errorf("awg %s: %q is not a whole number", key, v)
	}
	return n, true, nil
}

// amneziaOption builds mihomo's amnezia-wg-option. A config holding any AWG
// 3.x key runs on mihomo's 3.x device (version 3), which refuses AWG 1.5's
// J1-J3 and Itime; every other config stays on its legacy device.
func amneziaOption(iface map[string]string) (map[string]any, error) {
	opt := map[string]any{}
	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4"} {
		n, ok, err := awgInt(iface, k)
		if err != nil {
			return nil, err
		}
		if ok {
			if k == "jc" && (n < 0 || n > maxJunkPacketCount) {
				return nil, fmt.Errorf("awg jc: %d is outside 0 to %d", n, maxJunkPacketCount)
			}
			opt[k] = n
		}
	}
	if err := checkJunkSizes(opt); err != nil {
		return nil, err
	}
	// h1-h4 accept AWG 2.0 ranges; i1-i5 carry tag chains, checked once the
	// device that reads them is known.
	for _, k := range []string{"h1", "h2", "h3", "h4"} {
		if v := iface[k]; v != "" {
			if err := awgconfig.CheckRange(v); err != nil {
				return nil, fmt.Errorf("awg %s: %w", k, err)
			}
		}
	}
	for _, k := range []string{"h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"} {
		if v := iface[k]; v != "" {
			opt[k] = v
		}
	}

	awg3 := false
	for k, uapiName := range awgconfig.AWG3Keys {
		v := iface[k]
		if v == "" {
			continue
		}
		awg3 = true
		name := strings.ReplaceAll(uapiName, "_", "-")
		if _, err := awgconfig.AWG3Value(k, v); err != nil {
			return nil, fmt.Errorf("awg %s: %w", name, err)
		}
		switch k {
		case "headerprotectionkey":
			// mihomo decodes this one as padded standard base64.
			key, _ := awgconfig.KeyBytes(v)
			opt[name] = base64.StdEncoding.EncodeToString(key)
		case "randomtrailers", "disablecookies":
			opt[name], _ = awgconfig.ParseBool(v)
		default:
			opt[name] = v
		}
	}

	if awg3 {
		for _, k := range awgconfig.AWG15Keys {
			if iface[k] != "" {
				return nil, fmt.Errorf("awg: AWG 3.x keys cannot be combined with AWG 1.5's %s", k)
			}
		}
		if err := checkChains(iface, []string{"i1", "i2", "i3", "i4", "i5"}, checkV3Chain); err != nil {
			return nil, err
		}
		opt["version"] = 3
		return opt, nil
	}
	if err := checkChains(iface, []string{"i1", "i2", "i3", "i4", "i5", "j1", "j2", "j3"}, checkLegacyChain); err != nil {
		return nil, err
	}
	for _, group := range [][]string{{"i1", "i2", "i3", "i4", "i5"}, {"j1", "j2", "j3"}} {
		if err := checkConsecutive(iface, group); err != nil {
			return nil, err
		}
	}
	for _, k := range awgconfig.AWG15Keys {
		if k == "itime" {
			n, ok, err := awgInt(iface, k)
			if err != nil {
				return nil, err
			}
			if ok {
				if n < 0 || n > maxItimeSeconds {
					return nil, fmt.Errorf("awg itime: %d is outside 0 to %d seconds", n, maxItimeSeconds)
				}
				opt[k] = n
			}
			continue
		}
		if v := iface[k]; v != "" {
			opt[k] = v
		}
	}
	return opt, nil
}

// checkConsecutive refuses a chain that skips an index (i2 with no i1): the
// legacy device refuses the set when the indices are not 1 to n.
func checkConsecutive(iface map[string]string, keys []string) error {
	gap := ""
	for _, k := range keys {
		switch {
		case iface[k] == "":
			if gap == "" {
				gap = k
			}
		case gap != "":
			return fmt.Errorf("awg %s: needs %s, since junk packet indices run from 1 without a gap", k, gap)
		}
	}
	return nil
}

func checkChains(iface map[string]string, keys []string, check func(string) error) error {
	for _, k := range keys {
		if v := iface[k]; v != "" {
			if len(k)+1+len(v) >= bufio.MaxScanTokenSize {
				return fmt.Errorf("awg %s: longer than the device's configuration line holds", k)
			}
			if err := check(v); err != nil {
				return fmt.Errorf("awg %s: %w", k, err)
			}
		}
	}
	return nil
}

func splitCSV(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if v := strings.TrimSpace(f); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func splitWGAddresses(addr string) (v4, v6 string) {
	for _, a := range splitCSV(addr) {
		ipStr := a
		if slash := strings.IndexByte(ipStr, '/'); slash >= 0 {
			ipStr = ipStr[:slash]
		}
		ip := net.ParseIP(strings.TrimSpace(ipStr))
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			if v4 == "" {
				v4 = ipStr
			}
		} else if v6 == "" {
			v6 = ipStr
		}
	}
	return v4, v6
}

// ssProxy parses ss://method:pass@host:port and the base64-userinfo /
// fully-base64 SIP002 variants.
func ssProxy(link, name string) (map[string]any, error) {
	body := strings.TrimPrefix(link, "ss://")
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	if i := strings.IndexByte(body, '?'); i >= 0 {
		body = body[:i]
	}

	// Legacy whole-body base64 -> method:pass@host:port.
	if !strings.Contains(body, "@") {
		if decoded, err := decodeBase64(body); err == nil {
			body = decoded
		}
	}

	at := strings.LastIndex(body, "@")
	if at < 0 {
		return nil, linkverdict.New(linkverdict.Malformed, "missing Shadowsocks server host and port")
	}
	userInfo, hostPort := body[:at], body[at+1:]

	// userInfo is method:pass, or base64(method:pass).
	if !strings.Contains(userInfo, ":") {
		if decoded, err := decodeBase64(userInfo); err == nil {
			userInfo = decoded
		}
	}
	colon := strings.IndexByte(userInfo, ':')
	if colon < 0 {
		return nil, linkverdict.New(linkverdict.Malformed, "missing method or password for Shadowsocks")
	}
	method, password := userInfo[:colon], userInfo[colon+1:]

	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, linkverdict.Wrap(linkverdict.Malformed, "malformed Shadowsocks server address", err)
	}
	if host == "" {
		return nil, linkverdict.New(linkverdict.Malformed, "missing Shadowsocks server host")
	}
	port, err := linkPort(portStr)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"name":     name,
		"type":     "ss",
		"server":   host,
		"port":     port,
		"cipher":   method,
		"password": password,
		"udp":      true,
	}, nil
}

func decodeBase64(s string) (string, error) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("not base64")
}
