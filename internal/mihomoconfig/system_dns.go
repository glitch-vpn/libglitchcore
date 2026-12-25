//go:build !no_mihomo

package mihomoconfig

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"sync/atomic"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/dns"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// Mihomo's initial SystemResolver has its own public fallback when the
// device lists no servers. Its ordinary system:// client has none.
func systemNameservers(goos string) []dns.NameServer {
	if goos != "android" {
		return []dns.NameServer{{Net: "system"}}
	}
	// Mihomo starts all clients together. The device client waits one second.
	servers, err := dns.ParseNameServer([]string{dnsconfig.DefaultResolver, dnsconfig.SecondResolver, "easytier://" + DeviceResolverName})
	if err != nil {
		panic(err) // Only built-in addresses reach this parser.
	}
	return servers
}

// HideNames has a server that asks for ECH fail without a key. mihomo takes a
// record with an empty list for no ECH, and would send the server's name in the
// clear. A run with no DNS module has no resolver.
func HideNames(r resolver.Resolver) resolver.Resolver {
	if r == nil {
		return nil
	}
	return hidingResolver{r}
}

type hidingResolver struct{ resolver.Resolver }

func (r hidingResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	list, err := r.Resolver.ResolveECH(ctx, host)
	if err == nil && len(list) == 0 {
		return nil, errors.New("the name has no ECH key")
	}
	return list, err
}

var systemDNS systemResolver

func init() {
	systemDNS.current.Store(dns.NewResolver(dns.Config{Main: systemNameservers(runtime.GOOS)}).Resolver)
	resolver.SystemResolver = &systemDNS
}

// A first hop can dial while the config is still being built, and a resolver the
// session names is asked alone then too. Keep the choice scoped to this run, including
// a failed start, without rewriting a global that concurrent pings read.
func UseSessionDNS(cfg dnsconfig.Config, goos string) (restore func(), err error) {
	if goos != "android" && goos != "windows" {
		return nil, nil
	}
	return systemDNS.use(cfg)
}

type systemResolver struct {
	current atomic.Pointer[dns.Resolver]
}

func (r *systemResolver) use(cfg dnsconfig.Config) (func(), error) {
	servers := cfg.NormalizedServers("")
	if len(servers) == 0 {
		return nil, nil
	}
	main, err := dns.ParseNameServer(servers)
	if err != nil {
		return nil, err
	}
	bootstrap, err := dns.ParseNameServer(bootstrapResolvers(servers, cfg.NormalizedDirectServers()))
	if err != nil {
		return nil, err
	}
	next := dns.NewResolver(dns.Config{Main: main, Default: bootstrap}).Resolver
	idle := r.current.Swap(next)
	return func() {
		r.current.CompareAndSwap(next, idle)
		next.ResetConnection()
	}, nil
}

func (r *systemResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.current.Load().LookupIP(ctx, host)
}

func (r *systemResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.current.Load().LookupIPv4(ctx, host)
}

func (r *systemResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.current.Load().LookupIPv6(ctx, host)
}

func (r *systemResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	return HideNames(r.current.Load()).ResolveECH(ctx, host)
}

func (r *systemResolver) ExchangeContext(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	return r.current.Load().ExchangeContext(ctx, msg)
}

func (r *systemResolver) Invalid() bool    { return r.current.Load().Invalid() }
func (r *systemResolver) ClearCache()      { r.current.Load().ClearCache() }
func (r *systemResolver) ResetConnection() { r.current.Load().ResetConnection() }
