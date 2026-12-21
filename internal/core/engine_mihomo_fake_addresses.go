//go:build !no_mihomo

package core

import (
	"net/netip"
	"sync"

	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	mihomoCfg "github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub/executor"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
)

// mihomoFakePoolsKept is how many pools of a family stay after they stop
// answering. A copy into the next pool misses an address given out while
// it runs, and that address is only in the pool that gave it.
const mihomoFakePoolsKept = 4

// mihomoFakePools are the pools of the latest sessions that had each family,
// newest last.
var mihomoFakePools struct {
	mu     sync.RWMutex
	v4, v6 []*fakeip.Pool
}

func init() { fakeAddressBooks = append(fakeAddressBooks, mihomoFakeAddressName) }

func mihomoFakeAddressName(addr netip.Addr) (string, bool) {
	mihomoFakePools.mu.RLock()
	defer mihomoFakePools.mu.RUnlock()
	if name, ok := lookBackPools(mihomoFakePools.v4, addr); ok {
		return name, true
	}
	return lookBackPools(mihomoFakePools.v6, addr)
}

func lookBackPools(pools []*fakeip.Pool, addr netip.Addr) (string, bool) {
	for i := len(pools) - 1; i >= 0; i-- {
		if name, ok := pools[i].LookBack(addr); ok {
			return name, true
		}
	}
	return "", false
}

// carryMihomoFakeAddresses gives a parsed config's pools what the ones before
// them gave out, and has them carry it on.
func carryMihomoFakeAddresses(dns *mihomoCfg.DNS) {
	mihomoFakePools.mu.Lock()
	defer mihomoFakePools.mu.Unlock()
	carry := func(kept *[]*fakeip.Pool, session *fakeip.Pool) {
		if session == nil {
			return
		}
		pools := *kept
		if n := len(pools); n > 0 && pools[n-1] == session {
			return
		}
		if n := len(pools); n > 0 {
			session.CloneFrom(pools[n-1])
		}
		pools = append(pools, session)
		if extra := len(pools) - mihomoFakePoolsKept; extra > 0 {
			pools = append([]*fakeip.Pool(nil), pools[extra:]...)
		}
		*kept = pools
	}
	carry(&mihomoFakePools.v4, dns.FakeIPPool)
	carry(&mihomoFakePools.v6, dns.FakeIPPool6)
}

// mihomoHostMapper is mihomo's own mapper that also names the addresses its
// pools of this session do not hold: xray's, and, with fake-ip or IPv6 off
// now, those of mihomo's earlier sessions.
type mihomoHostMapper struct{ resolver.Enhancer }

func (mihomoHostMapper) MappingEnabled() bool { return true }

func (m mihomoHostMapper) IsFakeIP(addr netip.Addr) bool {
	if m.Enhancer.IsFakeIP(addr) {
		return true
	}
	_, ok := fakeAddressName(addr)
	return ok
}

func (m mihomoHostMapper) FindHostByIP(addr netip.Addr) (string, bool) {
	if name, ok := m.Enhancer.FindHostByIP(addr); ok {
		return name, true
	}
	return fakeAddressName(addr)
}

// executeMihomoConfig is mihomo's ApplyConfig with the fake addresses kept
// across it. ApplyConfig copies the running mapper by its concrete type and
// panics on another, so mihomo has its own back meanwhile.
func executeMihomoConfig(cfg *mihomoCfg.Config, force bool) {
	carryMihomoFakeAddresses(cfg.DNS)
	if mapper, ok := resolver.DefaultHostMapper.(mihomoHostMapper); ok {
		resolver.DefaultHostMapper = mapper.Enhancer
	}
	executor.ApplyConfig(cfg, force)
	if service := resolver.DefaultService; service != nil {
		resolver.DefaultService = mihomoconfig.DNSCanary{Service: service}
	}
	if mapper := resolver.DefaultHostMapper; mapper != nil {
		resolver.DefaultHostMapper = mihomoHostMapper{mapper}
	}
}
