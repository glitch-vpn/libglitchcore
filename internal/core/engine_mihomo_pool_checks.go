//go:build !no_mihomo

package core

import (
	"errors"
	"slices"
	"sync"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const (
	// providerChecks is how many members of one provider mihomo checks at once.
	providerChecks = 10
	// poolChecks is how many a session checks at once however little memory is
	// free. Fifty TLS servers take some 7 MB more than ten.
	poolChecks = 50
)

// poolProvider is a pool's provider that checks its members all at once: its
// parts share them out, each with a check of mihomo's own.
type poolProvider struct {
	*provider.CompatibleProvider // names the members and is never started
	parts                        []*provider.CompatibleProvider
	begin, retire                func()
}

var checksAtOnce = pinger.ChecksAtOnce

var errPoolShape = errors.New("a pool is not of the shape its checks are made for")

// checkAtOnce gives each pool of cfg, which nothing runs yet, a poolProvider.
// More checks than poolChecks go together only where the free memory allows as
// many pings. The main pool takes what it needs of them, and the pools that
// rules name share what is over by their size, ten each at the least.
func (r *mihomoRun) checkAtOnce(cfg *mihomoCfg.Config) error {
	checked := slices.DeleteFunc(slices.Clone(r.raw.ProxyGroup), func(group map[string]any) bool { return group["url"] == nil })
	sizes, members := map[string]int{}, 0
	for _, group := range checked {
		name, _ := group["name"].(string)
		whole, ok := cfg.Providers[name]
		if !ok {
			return errPoolShape
		}
		sizes[name] = whole.Count()
		members += whole.Count()
	}
	atOnce, main := max(poolChecks, checksAtOnce(members)), sizes[mihomoconfig.GroupTag]
	for _, group := range checked {
		name, _ := group["name"].(string)
		probe, _ := group["url"].(string)
		interval, _ := group["interval"].(int)
		whole, _ := cfg.Providers[name].(*provider.CompatibleProvider)
		proxy, _ := cfg.Proxies[name].(*adapter.Proxy)
		if whole == nil || proxy == nil || probe == "" || interval <= 0 {
			return errPoolShape
		}
		pool, ok := proxy.ProxyAdapter.(outboundgroup.ProxyGroup)
		if !ok || len(pool.Providers()) != 1 || pool.Providers()[0] != P.ProxyProvider(whole) {
			return errPoolShape
		}
		urlTest, ok := pool.(*outboundgroup.URLTest)
		if ok != (group["type"] == "url-test") {
			return errPoolShape
		}
		parted := &poolProvider{CompatibleProvider: whole, begin: func() {}, retire: func() {}}
		reported := func(members []C.Proxy) []C.Proxy { return members }
		if urlTest != nil && whole.Count() > 1 {
			held := r.holdPool(urlTest)
			proxy.ProxyAdapter = held
			parted.begin, parted.retire, reported = held.checksBegin, held.retire, held.reported
		}
		share := min(main, atOnce)
		if name != mihomoconfig.GroupTag {
			share = min(whole.Count(), max(0, atOnce-main)*whole.Count()/(members-main))
		}
		shared := make([][]C.Proxy, max(1, (share+providerChecks-1)/providerChecks))
		for i, member := range whole.Proxies() {
			part := i % len(shared)
			shared[part] = append(shared[part], member)
		}
		for _, some := range shared {
			part, err := provider.NewCompatibleProvider(name, some, provider.NewHealthCheck(reported(some), probe, 0, uint(interval), true, nil))
			if err != nil {
				return err
			}
			parted.parts = append(parted.parts, part)
		}
		cfg.Providers[name] = parted
		// The list the group itself reads, not a copy.
		pool.Providers()[0] = parted
		if pool.Providers()[0] != P.ProxyProvider(parted) {
			return errPoolShape
		}
	}
	return nil
}

func (p *poolProvider) Initial() error {
	p.begin()
	var errs []error
	for _, part := range p.parts {
		errs = append(errs, part.Initial())
	}
	return errors.Join(errs...)
}

func (p *poolProvider) HealthCheck() {
	var checks sync.WaitGroup
	for _, part := range p.parts {
		checks.Go(part.HealthCheck)
	}
	checks.Wait()
}

func (p *poolProvider) Touch() {
	for _, part := range p.parts {
		part.Touch()
	}
}

// Close closes the whole provider too: until then mihomo's finalizer of it keeps
// the config it is of in memory.
func (p *poolProvider) Close() error {
	p.retire()
	errs := []error{p.CompatibleProvider.Close()}
	for _, part := range p.parts {
		errs = append(errs, part.Close())
	}
	return errors.Join(errs...)
}
