//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/lru"
	"github.com/metacubex/mihomo/component/resolver"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// mihomoNames has the session's rules by address meet the names no rule by
// name took.
type mihomoNames struct {
	addresses *nameAddresses
	// resolver is the one asked. mihomo replaces its own variables under the
	// flows that arrive, so it is taken once the session's config is applied.
	resolver atomic.Pointer[resolver.Resolver]
	// severalSites are the app sockets that sent datagrams to more than the one
	// site their address sent direct. mihomo keeps a socket on the outbound of
	// its first datagram, so such a socket goes as if there were no addresses.
	severalSites *lru.LruCache[netip.AddrPort, struct{}]
}

func (n *mihomoNames) init(life context.Context) {
	n.severalSites = lru.New(lru.WithSize[netip.AddrPort, struct{}](1024), lru.WithAge[netip.AddrPort, struct{}](300))
	n.addresses = newNameAddresses(life, func(host string) ([]netip.Addr, bool) {
		asked := n.resolver.Load()
		if asked == nil {
			return nil, false
		}
		// mihomo waits on behind it for its own 5 s, and keeps a late answer.
		ctx, cancel := context.WithTimeout(life, nameLookupLimit)
		defer cancel()
		addresses, err := resolver.LookupIPv4WithResolver(ctx, host, *asked)
		return addresses, err == nil || errors.Is(err, resolver.ErrIPNotFound)
	})
}

// adopt takes the resolver of the config just applied: the one a direct dial
// asks where unlisted names go direct, else the general one, which asks through
// the proxy.
func (n *mihomoNames) adopt(prof routing.Profile) {
	asked := resolver.DefaultResolver
	if prof.ResolvedMode() == routing.ModeDirectAll {
		asked = resolver.DirectHostResolver
	}
	if asked != nil {
		n.resolver.Store(&asked)
	}
}

// directAtAddress names the outbound that dials a flow at the address its rule
// read.
const directAtAddress = "DIRECT-AT-ADDRESS"

// meetNames puts the session's own rule where cfg has the sub-rule of the names
// no rule took.
func (r *mihomoRun) meetNames(cfg *mihomoCfg.Config) {
	for i, rule := range cfg.Rules {
		if rule.RuleType() != C.SubRules || rule.Adapter() != mihomoconfig.UntakenNamesSubRule {
			continue
		}
		untaken := untakenNames{Rule: rule, run: r, pin: r.session.opts.routing.ResolvedMode() == routing.ModeProxyAll}
		for _, byAddress := range cfg.SubRules[mihomoconfig.UntakenNamesSubRule] {
			untaken.byAddress = append(untaken.byAddress, notedRule{byAddress})
		}
		cfg.Rules[i] = untaken
		cfg.Proxies[directAtAddress] = adapter.NewProxy(&directAtAddressOutbound{ProxyAdapter: cfg.Proxies["DIRECT"], names: &r.names})
	}
}

// untakenNames looks a name up and has the rules by address read its
// addresses, rule by rule. mihomo's own lookup for a rule keeps one address
// taken at random and has no limit of its own.
type untakenNames struct {
	C.Rule
	byAddress []C.Rule
	run       *mihomoRun
	// pin: a flow sent direct is dialed at the address that earned it. DIRECT
	// would look the name up again, at the direct resolvers, and dial whatever
	// that answer holds.
	pin bool
}

func (u untakenNames) Match(flow *C.Metadata, _ C.RuleMatchHelper) (bool, string) {
	if flow.Host == "" || flow.DstIP.IsValid() {
		return false, ""
	}
	if flow.NetWork == C.UDP {
		if flow.DstPort != quicPort {
			return false, ""
		}
		if _, several := u.run.names.severalSites.Get(flow.SourceAddrPort()); several {
			return false, ""
		}
	}
	addresses := u.run.names.addresses.of(flow.Host)
	for _, rule := range u.byAddress {
		for _, address := range addresses {
			at := *flow
			at.DstIP = address
			matched, outbound := rule.Match(&at, C.RuleMatchHelper{ResolveIP: func() {}, FindProcess: func() {}})
			if !matched {
				continue
			}
			if route := routeOf(&at); route != nil {
				route.flow, flow.RawDstAddr = flow, route
			}
			if u.pin && outbound == "DIRECT" {
				flow.DstIP, outbound = address, directAtAddress
			}
			return true, outbound
		}
	}
	return false, ""
}

// directAtAddressOutbound is DIRECT for a flow that keeps its name beside the
// address to dial.
type directAtAddressOutbound struct {
	C.ProxyAdapter
	names *mihomoNames
}

func (d *directAtAddressOutbound) DialContext(ctx context.Context, flow *C.Metadata) (C.Conn, error) {
	return d.ProxyAdapter.DialContext(ctx, withoutName(flow))
}

func (d *directAtAddressOutbound) ListenPacketContext(ctx context.Context, flow *C.Metadata) (C.PacketConn, error) {
	conn, err := d.ProxyAdapter.ListenPacketContext(ctx, withoutName(flow))
	if err != nil {
		return nil, err
	}
	return &oneSitePackets{PacketConn: conn, site: *flow, names: d.names}, nil
}

func withoutName(flow *C.Metadata) *C.Metadata {
	at := *flow
	at.Host = ""
	return &at
}

var errSeveralSites = errors.New("the socket sends to more than the site its address sent direct")

// oneSitePackets carries an app socket's datagrams to the one site that went
// direct by its address. With the first to anywhere else it closes, and the
// socket starts over on the route its names have without addresses: sent on
// from here, the datagram would leave direct, its name asked of the direct
// resolvers.
type oneSitePackets struct {
	C.PacketConn
	site  C.Metadata
	names *mihomoNames
}

func (p *oneSitePackets) ResolveUDP(_ context.Context, flow *C.Metadata) error {
	if flow.Host != p.site.Host {
		return p.startOver()
	}
	flow.DstIP = p.site.DstIP
	return nil
}

func (p *oneSitePackets) WriteTo(b []byte, to net.Addr) (int, error) {
	if address, ok := to.(*net.UDPAddr); !ok || address.AddrPort().Addr().Unmap() != p.site.DstIP {
		return 0, p.startOver()
	}
	return p.PacketConn.WriteTo(b, to)
}

func (p *oneSitePackets) startOver() error {
	p.names.severalSites.Set(p.site.SourceAddrPort(), struct{}{})
	_ = p.Close()
	return errSeveralSites
}
