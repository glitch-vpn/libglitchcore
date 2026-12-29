//go:build !no_mihomo

package core

import (
	"context"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
)

// poolHold is how long a flow waits for a pool's first answer. mihomo gives a
// dial five seconds, and what is left of them is the server's.
const poolHold = 3 * time.Second

// heldPool is a url-test pool whose flows wait until a member has answered its
// check. mihomo keeps a choice for ten seconds, and one made before any answer
// is the first of the list, silent or not. So until then nobody asks mihomo for
// one: a flow that has waited poolHold goes out past the choice.
type heldPool struct {
	*outboundgroup.URLTest
	run     *mihomoRun
	members []C.Proxy
	// decided is closed at the first answer, or once every member has failed.
	decided chan struct{}
	// overdue is closed poolHold after the checks began.
	overdue chan struct{}
	// retired is closed as a reset or a stop closes the pool.
	retired chan struct{}
	retire  func()

	mu     sync.Mutex
	failed map[C.Proxy]bool
}

func (r *mihomoRun) holdPool(group *outboundgroup.URLTest) *heldPool {
	retired := make(chan struct{})
	return &heldPool{
		URLTest: group, run: r, members: group.Proxies(),
		decided: make(chan struct{}), overdue: make(chan struct{}),
		retired: retired, retire: sync.OnceFunc(func() { close(retired) }),
		failed: map[C.Proxy]bool{},
	}
}

func (p *heldPool) checksBegin() {
	time.AfterFunc(poolHold, func() { close(p.overdue) })
}

// reported is the members, each telling the pool what became of its checks.
func (p *heldPool) reported(members []C.Proxy) []C.Proxy {
	reporting := make([]C.Proxy, len(members))
	for i, member := range members {
		reporting[i] = reportingMember{member, p}
	}
	return reporting
}

type reportingMember struct {
	C.Proxy
	pool *heldPool
}

func (m reportingMember) URLTest(ctx context.Context, url string, expected utils.IntRanges[uint16]) (uint16, error) {
	delay, err := m.Proxy.URLTest(ctx, url, expected)
	m.pool.checked(m.Proxy, err == nil)
	return delay, err
}

func (p *heldPool) checked(member C.Proxy, answered bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !answered {
		p.failed[member] = true
	}
	if !p.isDecided() && (answered || len(p.failed) == len(p.members)) {
		close(p.decided)
	}
}

func (p *heldPool) isDecided() bool {
	select {
	case <-p.decided:
		return true
	default:
		return false
	}
}

func (p *heldPool) wait(ctx context.Context, metadata *C.Metadata) error {
	// A flow that a reset brings here has waited already, so what is left of its
	// dial says when its own poolHold is over.
	var waited <-chan time.Time
	if deadline, limited := ctx.Deadline(); limited && !ofNoUser(metadata) {
		timer := time.NewTimer(time.Until(deadline) - (C.DefaultTCPTimeout - poolHold))
		defer timer.Stop()
		waited = timer.C
	}
	select {
	case <-p.decided:
	case <-p.overdue:
	case <-waited:
	case <-p.retired:
	case <-p.run.life.Done():
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// successor is the pool that a reset has put in the place of this one, nil
// without one. The reset holds mihomoConfigMu while it waits for dials to end,
// so nothing here waits for that lock.
func (p *heldPool) successor(ctx context.Context) C.Proxy {
	select {
	case <-p.retired:
	default:
		return nil
	}
	for !mihomoConfigMu.TryRLock() {
		if ctx.Err() != nil || p.run.life.Err() != nil {
			return nil
		}
		time.Sleep(parseLockPoll)
	}
	defer mihomoConfigMu.RUnlock()
	next, ok := mihomoTunnel.Proxies()[p.Name()]
	if !ok || mihomoRuns != p.run || next.Adapter() == C.ProxyAdapter(p) {
		return nil
	}
	return next
}

func (p *heldPool) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	return throughPool(ctx, p, metadata, p.URLTest.DialContext, C.Proxy.DialContext)
}

func (p *heldPool) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	return throughPool(ctx, p, metadata, p.URLTest.ListenPacketContext, C.Proxy.ListenPacketContext)
}

func throughPool[T C.Connection](
	ctx context.Context, p *heldPool, metadata *C.Metadata,
	chosen func(context.Context, *C.Metadata) (T, error), through func(C.Proxy, context.Context, *C.Metadata) (T, error),
) (conn T, err error) {
	if err = p.wait(ctx, metadata); err != nil {
		return conn, err
	}
	if next := p.successor(ctx); next != nil {
		return through(next, ctx, metadata)
	}
	if p.isDecided() {
		return chosen(ctx, metadata)
	}
	// Good servers can have failed the check because its page is dead, so what
	// failed says nothing yet of which member to take. The rest is what mihomo
	// does for a flow through its own choice.
	p.Touch()
	if conn, err = through(p.members[0], ctx, metadata); err != nil {
		if ctx.Err() == nil {
			go p.Providers()[0].HealthCheck()
		}
		return conn, err
	}
	conn.AppendToChains(p.URLTest)
	return conn, nil
}

// The rest never waits: mihomo asks it for every flow under the lock of its
// config, and the selection watch each second.

func (p *heldPool) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	if p.isDecided() {
		return p.URLTest.Unwrap(metadata, touch)
	}
	return p.members[0]
}

func (p *heldPool) Now() string { return p.Unwrap(nil, false).Name() }

func (p *heldPool) SupportUDP() bool { return p.Unwrap(nil, false).SupportUDP() }

func (p *heldPool) IsL3Protocol(metadata *C.Metadata) bool {
	return p.Unwrap(metadata, false).IsL3Protocol(metadata)
}
