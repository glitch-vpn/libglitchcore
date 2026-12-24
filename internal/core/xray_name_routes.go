//go:build !no_xray

package core

import (
	"context"
	"errors"
	"net/netip"

	dnsApp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	routingSession "github.com/xtls/xray-core/features/routing/session"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

// xrayNameRoutes is xray's router for a session whose rules by address take
// the names no rule by name took. Such a name is looked up once and routed
// again with its addresses. In proxy-all one that then goes direct is dialed
// at an address that earned it: by its name the outbound would look it up
// again, at the direct resolvers, and dial whatever that answer holds.
type xrayNameRoutes struct {
	routing.Router
	names     *nameAddresses
	directAll bool
}

func (r *xrayNameRoutes) PickRoute(flow routing.Context) (routing.Route, error) {
	route, err := r.Router.PickRoute(flow)
	if !errors.Is(err, common.ErrNoClue) || flow.GetTargetDomain() == "" || flow.GetSkipDNSResolve() {
		return route, err
	}
	udp := flow.GetNetwork() == xrayNet.Network_UDP
	switch flow.GetInboundTag() {
	case xrayconfig.AppTrafficTag:
		udp = udp && flow.GetTargetPort().Value() != quicPort
	case xrayconfig.ProxyInboundTag:
		// xray's SOCKS server keeps a client's datagrams, to whatever sites, on the
		// route of the first.
	default:
		return route, err
	}
	// The name the app asked for. A sniffed one may be another: with ECH it is
	// the front its provider shows for every site.
	if entering, ok := flow.(*routingSession.Context); ok && !udp && entering.Outbound.Target.Address.Family().IsDomain() {
		if route := r.byAddress(entering, r.names.of(entering.Outbound.Target.Address.Domain())); route != nil {
			return route, nil
		}
	}
	return r.Router.PickRoute(unresolvedFlow{flow})
}

// byAddress is the route the addresses give the flow, nil for none.
func (r *xrayNameRoutes) byAddress(flow *routingSession.Context, addresses []netip.Addr) routing.Route {
	if len(addresses) == 0 {
		return nil
	}
	resolved := resolvedFlow{Context: flow}
	for _, address := range addresses {
		resolved.addresses = append(resolved.addresses, address.AsSlice())
	}
	route, err := r.Router.PickRoute(resolved)
	if err != nil {
		return nil
	}
	if r.directAll || !xrayconfig.IsDirectTag(route.GetOutboundTag()) {
		return route
	}
	// The first rule any of the addresses meets took them: the address is the
	// one that meets it alone.
	for _, address := range resolved.addresses {
		alone, err := r.Router.PickRoute(resolvedFlow{flow, []xrayNet.IP{address}})
		if err == nil && alone.GetRuleTag() == route.GetRuleTag() {
			// The dispatcher hands the outbound this same target. The name stays
			// where a sniffed one is kept, for the inspector's record.
			flow.Outbound.RouteTarget = flow.Outbound.Target
			flow.Outbound.Target.Address = xrayNet.IPAddress(address)
			return alone
		}
	}
	return nil
}

// resolvedFlow is a flow to a name with the addresses found for it.
type resolvedFlow struct {
	routing.Context
	addresses []xrayNet.IP
}

func (f resolvedFlow) GetTargetIPs() []xrayNet.IP { return f.addresses }

// unresolvedFlow is a flow to a name whose addresses take it nowhere.
type unresolvedFlow struct{ routing.Context }

func (unresolvedFlow) GetInboundTag() string { return xrayconfig.UnresolvedNameTag }

// xrayNameLookupsKey carries the session's lookups in the instance's context
// to the dispatcher's constructor.
type xrayNameLookupsKey struct{}

// meetNames wraps router for the session of ctx, whose instance is being
// built, and gives the lookups with the inbound their queries enter under.
// sessionDNS is the instance's own DNS module.
func meetNames(ctx context.Context, router routing.Router, own *dnsApp.DNS, sessionDNS dns.Client) (met routing.Router, names *nameAddresses, queries string) {
	lookups, _ := ctx.Value(xrayNameLookupsKey{}).(*xrayconfig.NameLookups)
	if lookups == nil {
		return router, nil, ""
	}
	routes := &xrayNameRoutes{Router: router, directAll: lookups.DirectAll}
	switch {
	case lookups.DirectAll:
		routes.names = newNameAddresses(ctx, xrayLookup(sessionDNS))
	case own != nil:
		routes.names = newNameAddresses(ctx, xrayLookup(own))
	}
	return routes, routes.names, lookups.Tag()
}

// ownNameLookups is the DNS module of the session's own the lookups ask, nil
// where they ask none. It is made while the instance is, as xray makes its
// modules, and is none of the instance's features, so no dial asks it.
func ownNameLookups(ctx context.Context) (*dnsApp.DNS, error) {
	lookups, _ := ctx.Value(xrayNameLookupsKey{}).(*xrayconfig.NameLookups)
	if lookups == nil || lookups.Module == nil {
		return nil, nil
	}
	for _, server := range lookups.Module.Servers {
		server.TimeoutMs = uint64(nameLookupLimit.Milliseconds())
	}
	config, err := lookups.Module.Build()
	if err != nil {
		return nil, err
	}
	return dnsApp.New(ctx, config)
}

func xrayLookup(module dns.Client) func(host string) ([]netip.Addr, bool) {
	return func(host string) ([]netip.Addr, bool) {
		ips, _, err := module.LookupIP(host, dns.IPOption{IPv4Enable: true})
		if err != nil {
			return nil, errors.Is(err, dns.ErrEmptyResponse) || dns.RCodeFromError(err) != 0
		}
		addresses := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			if address, ok := netip.AddrFromSlice(ip); ok {
				addresses = append(addresses, address)
			}
		}
		return addresses, true
	}
}
