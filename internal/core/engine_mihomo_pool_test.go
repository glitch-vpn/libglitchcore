//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/utils"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
)

// poolMember is a server whose check ends after a time, with an answer or not,
// and is under way for ever where the time is zero.
type poolMember struct {
	C.Proxy
	ends    time.Duration
	answers bool
	refuses bool // the flows of apps

	answered, failed atomic.Bool
	checks           atomic.Int32
}

func (m *poolMember) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	m.checks.Add(1)
	var end <-chan time.Time
	if m.ends > 0 {
		end = time.After(m.ends)
	}
	select {
	case <-end:
	case <-ctx.Done():
	}
	m.answered.Store(m.answers && ctx.Err() == nil)
	m.failed.Store(!m.answered.Load())
	if m.failed.Load() {
		return 0, errors.New("no answer")
	}
	return 40, nil
}

func (m *poolMember) AliveForTestUrl(string) bool { return !m.failed.Load() }

func (m *poolMember) LastDelayForTestUrl(string) uint16 {
	if m.answered.Load() {
		return 40
	}
	return math.MaxUint16
}

func (m *poolMember) SupportUDP() bool { return true }

func (m *poolMember) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if m.refuses {
		return nil, errors.New("refused")
	}
	return m.Proxy.DialContext(ctx, metadata)
}

func (m *poolMember) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	if m.refuses {
		return nil, errors.New("refused")
	}
	return outbound.NewPacketConn(struct{ net.PacketConn }{}, outbound.NewBase(outbound.BaseOption{Name: m.Name()})), nil
}

// startTestPool has a run check an Auto of servers, called S0, S1 and so on.
func startTestPool(t *testing.T, servers ...*poolMember) (run *mihomoRun, pool C.Proxy) {
	t.Helper()
	run = newMihomoRun(&engineSession{})
	t.Cleanup(run.endLife)
	return run, makeTestPool(t, run, servers...)
}

// makeTestPool makes run's Auto, the first or another, and begins its checks.
func makeTestPool(t *testing.T, run *mihomoRun, servers ...*poolMember) (pool C.Proxy) {
	t.Helper()
	var members []C.Proxy
	for i, server := range servers {
		server.Proxy = newPipeOutbound(fmt.Sprintf("S%d", i), C.Vless)
		members = append(members, server)
	}
	whole, err := provider.NewCompatibleProvider("Auto", members, provider.NewHealthCheck(members, "", 0, 0, true, nil))
	if err != nil {
		t.Fatal(err)
	}
	const probe = "http://probe.test"
	group, err := outboundgroup.NewURLTest(outboundgroup.GroupCommonOption{Name: "Auto", URL: probe},
		outboundgroup.URLTestOption{}, members[0], []P.ProxyProvider{whole})
	if err != nil {
		t.Fatal(err)
	}
	pool = adapter.NewProxy(group)
	run.raw = &mihomoCfg.RawConfig{ProxyGroup: []map[string]any{{"name": "Auto", "type": "url-test", "url": probe, "interval": 300}}}
	run.config = &mihomoCfg.Config{Proxies: map[string]C.Proxy{"Auto": pool}, Providers: map[string]P.ProxyProvider{"Auto": whole}}
	if err := run.checkAtOnce(run.config); err != nil {
		t.Fatal(err)
	}
	if err := run.config.Providers["Auto"].Initial(); err != nil {
		t.Fatal(err)
	}
	providers := run.config.Providers
	t.Cleanup(func() { closeMihomoOutbounds(nil, providers) })
	// As for every flow, and as the watch of the server in use does.
	pool.Unwrap(nil, false)
	pool.SupportUDP()
	pool.IsL3Protocol(nil)
	pool.Adapter().(interface{ Now() string }).Now()
	return pool
}

// openFlow opens a flow through the pool and names the server that took it.
func openFlow(ctx context.Context, pool C.Proxy, network C.NetWork) (server string, waited time.Duration, err error) {
	began := time.Now()
	flow := &C.Metadata{NetWork: network, Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1")}
	if network == C.UDP {
		conn, err := pool.ListenPacketContext(ctx, flow)
		if err != nil {
			return "", time.Since(began), err
		}
		return conn.Chains().String(), time.Since(began), nil
	}
	conn, err := pool.DialContext(ctx, flow)
	if err != nil {
		return "", time.Since(began), err
	}
	defer conn.Close()
	return conn.Chains().String(), time.Since(began), nil
}

func TestMihomoPool_FlowsWaitForTheFirstAnswer(t *testing.T) {
	const never = time.Duration(0)
	for name, c := range map[string]struct {
		first, second *poolMember
		server        string
		waited        time.Duration
	}{
		"the first is silent":                  {&poolMember{ends: never}, &poolMember{ends: time.Second, answers: true}, "Auto[S1]", time.Second},
		"the first answers":                    {&poolMember{ends: time.Second, answers: true}, &poolMember{ends: never}, "Auto[S0]", time.Second},
		"the first refuses the check":          {&poolMember{ends: time.Millisecond}, &poolMember{ends: time.Second, answers: true}, "Auto[S1]", time.Second},
		"every one refuses the check":          {&poolMember{ends: time.Millisecond}, &poolMember{ends: time.Second}, "Auto[S0]", time.Second},
		"nobody answers in time":               {&poolMember{ends: never}, &poolMember{ends: never}, "Auto[S0]", poolHold},
		"the first refuses, the second is mum": {&poolMember{ends: time.Second}, &poolMember{ends: never}, "Auto[S0]", poolHold},
	} {
		for _, network := range []C.NetWork{C.TCP, C.UDP} {
			t.Run(name+" "+network.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					first, second := &poolMember{ends: c.first.ends, answers: c.first.answers}, &poolMember{ends: c.second.ends, answers: c.second.answers}
					_, pool := startTestPool(t, first, second)
					server, waited, err := openFlow(t.Context(), pool, network)
					if err != nil || server != c.server || waited != c.waited {
						t.Errorf("through %s after %s, %v; want %s after %s", server, waited, err, c.server, c.waited)
					}
					if _, waited, _ := openFlow(t.Context(), pool, network); waited != 0 {
						t.Errorf("the next one waits %s", waited)
					}
				})
			})
		}
	}
}

// What went out before any answer leaves mihomo no choice to keep.
func TestMihomoPool_ChoosesAtAnAnswerThatComesLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, pool := startTestPool(t, &poolMember{}, &poolMember{ends: 4 * time.Second, answers: true})
		if server, _, err := openFlow(t.Context(), pool, C.TCP); server != "Auto[S0]" {
			t.Fatalf("went out through %q, %v", server, err)
		}
		time.Sleep(2 * time.Second)
		if server, _, err := openFlow(t.Context(), pool, C.TCP); server != "Auto[S1]" {
			t.Errorf("after an answer: through %q, %v", server, err)
		}
	})
}

// A flow that went out before any answer counts as a use of the pool, which goes
// on being checked, and its refusal asks for the checks again.
func TestMihomoPool_TakesAFlowPastTheWaitForAnother(t *testing.T) {
	for _, network := range []C.NetWork{C.TCP, C.UDP} {
		t.Run(network.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, pool := startTestPool(t, &poolMember{}, &poolMember{})
				time.Sleep(poolHold)
				server, _, err := openFlow(t.Context(), pool, network)
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(300 * time.Second)
				if checks := pool.Adapter().(*heldPool).members[0].(*poolMember).checks.Load(); checks != 2 {
					t.Errorf("after a flow through %s the pool has had %d checks, want a second", server, checks)
				}
			})
			synctest.Test(t, func(t *testing.T) {
				// The first is checked beside other servers than the silent second.
				servers := []*poolMember{{ends: time.Second, refuses: true}, {}}
				for range 2 * providerChecks {
					servers = append(servers, &poolMember{ends: time.Second})
				}
				_, pool := startTestPool(t, servers...)
				time.Sleep(poolHold)
				if server, _, err := openFlow(t.Context(), pool, network); err == nil {
					t.Fatalf("%s takes the flow", server)
				}
				synctest.Wait()
				if first, second := servers[0].checks.Load(), servers[1].checks.Load(); first != 2 || second != 1 {
					t.Errorf("%d checks of the one that refused and %d of one still being asked, want 2 and 1", first, second)
				}
			})
		})
	}
}

// Mihomo gives a dial five seconds, however many resets come in them.
func TestMihomoPool_AResetBeginsNoWaitAnew(t *testing.T) {
	proxies, providers := mihomoTunnel.Proxies(), mihomoTunnel.Providers()
	running := mihomoRuns
	t.Cleanup(func() { mihomoTunnel.UpdateProxies(proxies, providers); mihomoRuns = running })
	for _, network := range []C.NetWork{C.TCP, C.UDP} {
		t.Run(network.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				run, pool := startTestPool(t, &poolMember{refuses: true}, &poolMember{})
				mihomoRuns = run
				reset := func(first *poolMember) {
					mihomoConfigMu.Lock()
					defer mihomoConfigMu.Unlock()
					before := run.config.Providers
					next := makeTestPool(t, run, first, &poolMember{})
					mihomoTunnel.UpdateProxies(map[string]C.Proxy{"Auto": next}, nil)
					closeMihomoOutbounds(nil, before)
				}
				time.AfterFunc(time.Second, func() { reset(&poolMember{refuses: true}) })
				time.AfterFunc(2500*time.Millisecond, func() { reset(&poolMember{}) })
				dial, done := context.WithTimeout(t.Context(), C.DefaultTCPTimeout)
				defer done()
				if server, waited, err := openFlow(dial, pool, network); server != "Auto[S0]" || waited != poolHold {
					t.Errorf("through %q after %s, %v; want the last pool's first after %s", server, waited, err, poolHold)
				}
			})
		})
	}
}

func TestMihomoPool_OfOneServerWaitsForNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, pool := startTestPool(t, &poolMember{})
		if server, waited, err := openFlow(t.Context(), pool, C.TCP); server != "Auto[S0]" || waited != 0 {
			t.Errorf("through %q after %s, %v", server, waited, err)
		}
	})
}

func TestMihomoPool_LetsGoOfAFlowThatIsOver(t *testing.T) {
	for name, end := range map[string]func(run *mihomoRun, giveUp func()){
		"the app gave up":   func(_ *mihomoRun, giveUp func()) { giveUp() },
		"the session ended": func(run *mihomoRun, _ func()) { run.endLife() },
		"the pool is reset": func(run *mihomoRun, _ func()) { closeMihomoOutbounds(nil, run.config.Providers) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				run, pool := startTestPool(t, &poolMember{}, &poolMember{})
				ctx, giveUp := context.WithCancel(t.Context())
				defer giveUp()
				time.AfterFunc(time.Second, func() { end(run, giveUp) })
				_, waited, err := openFlow(ctx, pool, C.TCP)
				if waited != time.Second {
					t.Errorf("it waits %s, want a second", waited)
				}
				if ctx.Err() != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("what the app gave up went on: %v", err)
				}
			})
		})
	}
}
