package core

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"go4.org/netipx"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

var parkedRouteHalves = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/1"),
	netip.MustParsePrefix("128.0.0.0/1"),
	netip.MustParsePrefix("::/1"),
	netip.MustParsePrefix("8000::/1"),
}

var parkedLAN = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

var lookupIPv4 = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

// errResolverSilent: no DNS server answered at all, not even with a refusal.
var errResolverSilent = errors.New("no DNS server answered")

// untilResolverSilent is lookup for the names of one pool, which are asked one
// after another under coreMutex: once every server stayed silent for one name,
// the rest fail at once instead of each waiting as long.
func untilResolverSilent(lookup func(context.Context, string) ([]net.IP, error)) func(context.Context, string) ([]net.IP, error) {
	var silent error
	return func(ctx context.Context, host string) ([]net.IP, error) {
		if silent != nil {
			return nil, silent
		}
		ips, err := lookup(ctx, host)
		if errors.Is(err, errResolverSilent) {
			silent = err
		}
		return ips, err
	}
}

// parkedRoutes are the routes of the sink adapter, or of a tunnel. They name no
// server: the engines bind their own sockets to the physical interface, which
// picks it before the routes do.
func parkedRoutes(sink, lanDirect bool) []netip.Prefix {
	var public netipx.IPSetBuilder
	for _, half := range parkedRouteHalves {
		public.AddPrefix(half)
	}
	for _, prefix := range parkedLAN {
		public.RemovePrefix(prefix)
	}
	set, _ := public.IPSet()
	var routes []netip.Prefix
	for _, prefix := range set.Prefixes() {
		if prefix.Bits() == 1 {
			// Use the same split in both adapters so a LAN /1 loses on prefix length.
			first := netip.PrefixFrom(prefix.Addr(), 2)
			last := netip.PrefixFrom(netipx.RangeOfPrefix(prefix).To(), 2).Masked()
			routes = append(routes, first, last)
		} else {
			routes = append(routes, prefix)
		}
	}
	if sink {
		return routes
	}

	// Keep the private routes out of the public IP set so adjacent prefixes
	// never coalesce into a route wider than a sink route.
	var private netipx.IPSetBuilder
	for _, prefix := range parkedLAN {
		private.AddPrefix(prefix)
	}
	if lanDirect {
		for _, cidr := range routing.LocalNetworkTunBypass {
			private.RemovePrefix(netip.MustParsePrefix(cidr))
		}
	}
	set, _ = private.IPSet()
	return append(routes, set.Prefixes()...)
}
