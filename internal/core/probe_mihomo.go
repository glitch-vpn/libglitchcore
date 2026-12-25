//go:build !no_mihomo

package core

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
)

// mihomoProbeDial is the liveness probe's dial. In a pool with a WireGuard or
// AmneziaWG outbound, which finds a name's address itself and may pick IPv6,
// the probe is held to IPv4 until the exit's IPv6 is known to carry
// (ipv4UntilExitCarriesIPv6); any other pool sends the name to the server, which
// picks a family that works.
func (s *engineSession) mihomoProbeDial(inbound mihomoconfig.Inbound) tunnelDialFunc {
	dial, _ := s.mihomoProbeDialTo(mihomoconfig.Target(s.links), inbound)
	return dial
}

// mihomoProbeDialTo's release closes what its lookups keep open.
func (s *engineSession) mihomoProbeDialTo(target string, inbound mihomoconfig.Inbound) (dial tunnelDialFunc, release func()) {
	dial = s.mihomoTunnelDial(target)
	if !mihomoconfig.ResolvesNamesLocally(s.links) {
		return dial, func() {}
	}
	lookup, release := mihomoProbeResolver(target, mihomoconfig.OutboundResolvers(inbound))
	return s.ipv4UntilExitCarriesIPv6(dial, lookup), release
}

// mihomoProbeResolver finds a name's IPv4 address as the WireGuard outbound
// finds it for its own flows: with the session's resolvers, each dialled through
// the pinned target, whatever the routing tiers or the engine's own resolver
// say. As for the outbound's own lookups, a resolver given by name is found from
// the device, and `system://` and `dhcp://` resolvers ask from the device
// (resolveInsideTunnel in mihomoconfig).
func mihomoProbeResolver(target string, servers []string) (lookup func(ctx context.Context, host string) (netip.Addr, error), release func()) {
	newResolver := func(pinned C.Proxy) (probeResolver, error) {
		nameServers, err := dns.ParseNameServer(servers)
		if err != nil {
			return nil, err
		}
		for i := range nameServers {
			nameServers[i].ProxyAdapter = pinned
		}
		return dns.NewResolver(dns.Config{Main: nameServers}).Resolver, nil
	}
	var mu sync.Mutex
	var shared probeResolver
	var sharedProxy C.Proxy
	release = func() {
		mu.Lock()
		defer mu.Unlock()
		if shared != nil {
			shared.ResetConnection()
		}
	}
	return func(ctx context.Context, host string) (netip.Addr, error) {
		pinned, ok := mihomoProxy(target)
		if !ok {
			return netip.Addr{}, fmt.Errorf("proxy %s not found", target)
		}
		fresh := func() (probeResolver, error) { return newResolver(pinned) }
		sharedResolver := func() (probeResolver, error) {
			mu.Lock()
			defer mu.Unlock()
			if sharedProxy != pinned {
				next, err := fresh()
				if err != nil {
					return nil, err
				}
				if shared != nil {
					shared.ResetConnection()
				}
				shared, sharedProxy = next, pinned
			}
			return shared, nil
		}
		return lookupIPv4Retransmitting(ctx, probeLookupFirstWait, sharedResolver, fresh, host)
	}, release
}

// probeResolver is the part of mihomo's *dns.Resolver the probe's lookup uses.
type probeResolver interface {
	LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error)
	ResetConnection()
}

// lookupIPv4Retransmitting finds host's IPv4 address. The first attempt asks
// the shared resolver, which keeps its cache across probes. A resolver joins a
// repeated question to the one still in flight and waits out that query's own
// five seconds, so each retransmit asks a resolver of its own, to the same
// servers through the same target, and resets its connections when its attempt
// ends, since a DNS-over-HTTPS resolver would otherwise keep one open for
// minutes. A retransmit leaves only after the first query is lost, at most about
// five times in a probe's eight seconds.
func lookupIPv4Retransmitting(ctx context.Context, firstWait time.Duration, shared, fresh func() (probeResolver, error), host string) (netip.Addr, error) {
	attempts := 0
	addrs, err := lookupRetransmitting(ctx, firstWait, func(ctx context.Context) ([]netip.Addr, error) {
		attempts++
		if attempts == 1 {
			resolver, err := shared()
			if err != nil {
				return nil, err
			}
			return resolver.LookupIPv4(ctx, host)
		}
		resolver, err := fresh()
		if err != nil {
			return nil, err
		}
		defer resolver.ResetConnection()
		return resolver.LookupIPv4(ctx, host)
	})
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("no IPv4 address for %s", host)
	}
	return addrs[0], nil
}
