package core

import (
	"net/netip"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

type ipv6AnswerExpiry struct{ direct, proxy time.Time }

// More than one name may share an address. A proxy answer makes it unsafe to
// reset a SYN by address alone until that answer expires.
type directIPv6Answers struct {
	mu        sync.Mutex
	addresses *lru.Cache[netip.Addr, ipv6AnswerExpiry]
}

func (a *directIPv6Answers) record(addr netip.Addr, ttl uint32, direct bool) {
	if !addr.Is6() || addr.Is4In6() || !addr.IsGlobalUnicast() || fakeIPv6Pools.Contains(addr) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.addresses == nil {
		a.addresses, _ = lru.New[netip.Addr, ipv6AnswerExpiry](4096)
	}
	answer, _ := a.addresses.Peek(addr)
	expiry := time.Now().Add(time.Duration(max(ttl, 1)) * time.Second)
	if direct {
		if answer.direct.Before(expiry) {
			answer.direct = expiry
		}
	} else if answer.proxy.Before(expiry) {
		answer.proxy = expiry
	}
	a.addresses.Add(addr, answer)
}

func (a *directIPv6Answers) lookup(destination netip.AddrPort) (bool, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.addresses == nil {
		return false, false
	}
	answer, ok := a.addresses.Get(destination.Addr())
	if !ok {
		return false, false
	}
	now := time.Now()
	if now.Before(answer.proxy) {
		return false, true
	}
	direct := now.Before(answer.direct)
	return direct, direct
}
