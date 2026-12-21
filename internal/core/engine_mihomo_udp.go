//go:build !no_mihomo

package core

import (
	"net"
	"sync"
	"sync/atomic"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rules/common"
)

// Datagram processing outlives admission to mihomo's shared worker queues.
// Only operations that can reach the network or an app need to finish on close.
type mihomoUDP struct {
	prefix string
	mu     sync.Mutex
	sealed bool
	active sync.WaitGroup
}

var mihomoUDPSequence atomic.Uint64

func (u *mihomoUDP) start() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.sealed {
		return false
	}
	u.active.Add(1)
	return true
}

func (u *mihomoUDP) seal() {
	u.mu.Lock()
	u.sealed = true
	u.mu.Unlock()
}

func (u *mihomoUDP) wait() { u.active.Wait() }

// A clone of the metadata keeps RawSrcAddr, including across sniffing and FakeIP.
type mihomoUDPSource struct {
	net.Addr
	owner *mihomoUDP
}

func (u *mihomoUDP) refuses(m *C.Metadata) bool {
	source, ok := m.RawSrcAddr.(mihomoUDPSource)
	if !ok {
		return false
	}
	if source.owner != u {
		return true
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.sealed
}

// mihomo replaces proxies before rules. The outgoing rule must reject a
// retired packet even while the incoming adapters are already visible.
type mihomoUDPRule struct {
	C.Rule
	owner *mihomoUDP
}

func (r mihomoUDPRule) Match(m *C.Metadata, _ C.RuleMatchHelper) (bool, string) {
	return r.owner.refuses(m), "REJECT"
}

func (r *mihomoRun) guardUDP() {
	r.config.Rules = append([]C.Rule{mihomoUDPRule{common.NewMatch("REJECT"), &r.udp}}, r.config.Rules...)
}
