//go:build !no_mihomo && !with_tun2socks

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/component/resolver"
	mihomoConfig "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
)

type udpTestExit struct {
	C.ProxyAdapter
	dial func(context.Context) error
}

func (e udpTestExit) ListenPacketContext(ctx context.Context, _ *C.Metadata) (C.PacketConn, error) {
	return nil, e.dial(ctx)
}

func udpTestMetadata() *C.Metadata {
	return &C.Metadata{
		NetWork: C.UDP, Type: C.TUN, SrcIP: netip.MustParseAddr("192.0.2.17"), SrcPort: 23333,
		DstIP: netip.MustParseAddr("203.0.113.52"), DstPort: 443,
	}
}

type udpTestPacket struct {
	*recordedPacket
	beforeDrop func()
}

func newUDPTestPacket() *udpTestPacket {
	return &udpTestPacket{recordedPacket: &recordedPacket{dropped: make(chan struct{}, 2), answered: make(chan string, 1)}}
}

func (p *udpTestPacket) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(udpTestMetadata().SourceAddrPort())
}

func (p *udpTestPacket) Drop() {
	if p.beforeDrop != nil {
		p.beforeDrop()
	}
	p.recordedPacket.Drop()
}

func awaitUDPTest(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the datagram")
	}
}

func udpTestRun(t *testing.T, target string, attempts *atomic.Int32) *mihomoRun {
	t.Helper()
	r := newMihomoRun(&engineSession{})
	r.home = mihomoHomeDir
	var err error
	r.raw, err = mihomoConfig.UnmarshalRawConfig([]byte("mode: rule\nlog-level: silent\nproxy-groups: [{name: choice, type: select, proxies: [DIRECT]}]\nrules: ['MATCH," + target + "']"))
	if err != nil {
		t.Fatal(err)
	}
	mihomoParseMu.Lock()
	r.config, err = r.parse()
	mihomoParseMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	direct := r.config.Proxies["DIRECT"].(*adapter.Proxy).ProxyAdapter.(*followedOutbound)
	direct.ProxyAdapter = udpTestExit{direct.ProxyAdapter, func(context.Context) error {
		attempts.Add(1)
		return resolver.ErrIPNotFound
	}}
	r.begin(nil)
	t.Cleanup(r.close)
	return r
}

func TestMihomoUDP_QueuedPacketDoesNotUseTheNextRoute(t *testing.T) {
	skipWhereMihomoRaces(t)
	for _, exit := range []string{"DIRECT", "choice"} {
		t.Run(exit, func(t *testing.T) { checkQueuedUDP(t, exit) })
	}
}

func checkQueuedUDP(t *testing.T, exit string) {
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	var attempts atomic.Int32
	old := udpTestRun(t, "REJECT", &attempts)
	door := old.feed().(*mihomoTunFlows).handler.Tunnel
	held, packet := newUDPTestPacket(), newUDPTestPacket()
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	held.beforeDrop = func() { close(entered); <-release }
	// The queue hashes the source. Hold its worker in an invalid packet's Drop.
	blocker := &enteringPacket{UDPPacket: held, door: door.(mihomoDoor)}
	blocker.read.Store(true)
	mihomoTunnel.Tunnel.HandleUDPPacket(blocker, &C.Metadata{NetWork: C.UDP, Type: C.TUN})
	awaitUDPTest(t, entered)
	source := udpTestMetadata()
	door.HandleUDPPacket(packet, source)
	if source.RawSrcAddr.String() != source.SourceAddress() {
		t.Fatal("the NAT key changed the source used by routing")
	}
	if matched, _ := old.config.Rules[0].Match(source, C.RuleMatchHelper{}); matched {
		t.Fatal("the active session's packet was refused")
	}
	old.session.over.Store(true)
	closeForChange(old)
	next := udpTestRun(t, exit, &attempts)
	for _, run := range []*mihomoRun{old, next} {
		if matched, target := run.config.Rules[0].Match(source.Clone().Pure(), C.RuleMatchHelper{}); !matched || target != "REJECT" {
			t.Fatal("a retired packet reached the routing rules")
		}
	}
	current := next.feed().(*mihomoTunFlows).handler.Tunnel
	fresh := newUDPTestPacket()
	if blocker.LocalAddr().String() == (&enteringPacket{UDPPacket: fresh, door: current.(mihomoDoor)}).LocalAddr().String() {
		t.Fatal("two sessions share a NAT key")
	}
	unblock()
	awaitUDPTest(t, packet.dropped)
	if attempts.Load() != 0 || len(packet.dropped) != 0 {
		t.Fatal("the old datagram dialed DIRECT or was released twice")
	}
	current.HandleUDPPacket(fresh, udpTestMetadata())
	awaitUDPTest(t, fresh.dropped)
	if attempts.Load() == 0 {
		t.Fatal("the new datagram did not reach DIRECT")
	}
}

func TestMihomoUDP_ResetKeepsDirectSession(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	run := udpTestRun(t, "DIRECT", new(atomic.Int32))
	door := run.feed().(*mihomoTunFlows).handler.Tunnel.(mihomoDoor)
	packet := &enteringPacket{UDPPacket: newUDPTestPacket(), door: door}
	key := packet.LocalAddr().String()
	direct := run.config.Proxies["DIRECT"].(*adapter.Proxy).ProxyAdapter.(*followedOutbound)
	call := &heldUDPCall{release: make(chan struct{})}
	flow := &mihomoUDPFlow{outbound: direct, PacketConn: call, fromTunnel: true}
	if !run.flows.add(flow) {
		t.Fatal("direct flow refused")
	}
	defer run.flows.forget(flow)
	run.resetConnections()
	close(call.release)
	if _, err := flow.WriteTo(nil, nil); err != nil || packet.LocalAddr().String() != key {
		t.Fatalf("direct flow lost its session after reset: %v", err)
	}
}

type discardingUDPQueue struct {
	C.Tunnel
	admitted int
}

func (q *discardingUDPQueue) HandleUDPPacket(C.UDPPacket, *C.Metadata) { q.admitted++ }

func TestMihomoUDP_CloseDoesNotDependOnQueueReleases(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		run := newMihomoRun(&engineSession{})
		queue := &discardingUDPQueue{}
		door := mihomoDoor{Tunnel: queue, run: run}
		// A sender racing its own close can lose a datagram without calling Drop.
		const burst = 4096
		for range burst {
			door.HandleUDPPacket(newUDPTestPacket(), udpTestMetadata())
		}
		late := newUDPTestPacket()
		attempt := &enteringPacket{UDPPacket: late, door: door, flow: udpTestMetadata()}
		attempt.Drop()
		closeForChange(run)
		awaitUDPTest(t, late.dropped)
		if queue.admitted != burst || len(late.dropped) != 0 {
			t.Fatalf("admitted %d datagrams, want %d and no retry", queue.admitted, burst)
		}
	})
}

type heldUDPCall struct {
	C.PacketConn
	C.UDPPacket
	release chan struct{}
}

func (c *heldUDPCall) ResolveUDP(context.Context, *C.Metadata) error { <-c.release; return nil }
func (c *heldUDPCall) WriteTo(b []byte, _ net.Addr) (int, error)     { <-c.release; return len(b), nil }
func (c *heldUDPCall) WriteBack(b []byte, _ net.Addr) (int, error)   { <-c.release; return len(b), nil }
func (c *heldUDPCall) LocalAddr() net.Addr                           { return &net.UDPAddr{} }

func TestMihomoUDP_CloseJoinsOnlyAdmittedOperations(t *testing.T) {
	for _, operation := range []string{"dial", "resolve", "write", "reply"} {
		t.Run(operation, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newMihomoRun(&engineSession{})
				call := &heldUDPCall{release: make(chan struct{})}
				out := &followedOutbound{run: r, ProxyAdapter: udpTestExit{dial: func(ctx context.Context) error {
					<-ctx.Done()
					<-call.release
					return ctx.Err()
				}}}
				flow := &mihomoUDPFlow{outbound: out, PacketConn: call, fromTunnel: true}
				p := &enteringPacket{door: mihomoDoor{run: r}, UDPPacket: call}
				m := udpTestMetadata()
				m.RawSrcAddr = mihomoUDPSource{call.LocalAddr(), &r.udp}
				go func() {
					switch operation {
					case "dial":
						conn, err := out.ListenPacketContext(t.Context(), m)
						if err != nil {
							t.Errorf("canceled dial could be retried: %v", err)
							return
						}
						_ = conn.Close()
					case "resolve":
						_ = flow.ResolveUDP(t.Context(), m)
					case "write":
						_, _ = flow.WriteTo(nil, nil)
					case "reply":
						_, _ = p.WriteBack(nil, nil)
					}
				}()
				synctest.Wait()
				done := make(chan struct{})
				go func() { closeForChange(r); close(done) }()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("closed with operation still active")
				default:
				}
				close(call.release)
				<-done
				closeForChange(r)
				if _, err := flow.WriteTo(nil, nil); !errors.Is(err, errSessionEnded) {
					t.Errorf("late write: %v", err)
				}
				if _, err := p.WriteBack(nil, nil); !errors.Is(err, errSessionEnded) {
					t.Errorf("late reply: %v", err)
				}
				if err := flow.ResolveUDP(t.Context(), m); !errors.Is(err, errSessionEnded) {
					t.Errorf("late lookup: %v", err)
				}
			})
		})
	}
}
