//go:build !no_mihomo

package core

import (
	"net/netip"
	"sync"

	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	mihomoCfg "github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub/executor"
)

// mihomoFakePools are the pools of the latest session that had each family.
var mihomoFakePools struct {
	mu     sync.RWMutex
	v4, v6 *fakeip.Pool
}

func init() { fakeAddressBooks = append(fakeAddressBooks, mihomoFakeAddressName) }

func mihomoFakeAddressName(addr netip.Addr) (string, bool) {
	mihomoFakePools.mu.RLock()
	defer mihomoFakePools.mu.RUnlock()
	for _, pool := range []*fakeip.Pool{mihomoFakePools.v4, mihomoFakePools.v6} {
		if pool == nil {
			continue
		}
		if name, ok := pool.LookBack(addr); ok {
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
	carry := func(kept **fakeip.Pool, session *fakeip.Pool) {
		if session == nil || session == *kept {
			return
		}
		if *kept != nil {
			session.CloneFrom(*kept)
		}
		*kept = session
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
	if mapper := resolver.DefaultHostMapper; mapper != nil {
		resolver.DefaultHostMapper = mihomoHostMapper{mapper}
	}
}
