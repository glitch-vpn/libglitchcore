//go:build !no_mihomo

package core

import (
	"errors"
	"sync/atomic"
	"testing"

	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

func TestMihomoResetUsesAppliedTunSettings(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	previous := listener.LastTunConf
	t.Cleanup(func() {
		mihomoTeardown()
		listener.LastTunConf = previous
	})
	parse := func() (*mihomoCfg.Config, error) {
		return mihomoCfg.Parse([]byte(mihomoTeardownConfig))
	}
	initial, err := parse()
	if err != nil {
		t.Fatal(err)
	}
	// A bad DNS hijack address prevents a device open if equality regresses.
	want := initial.General.Tun
	want.Enable = true
	want.FileDescriptor = 42
	want.DNSHijack = []string{"invalid"}
	listener.LastTunConf = want

	var x CoreController
	mark := x.sessionGen.Load()
	x.mihomoSession.up(mark)
	applied := false
	x.resetMihomoConnections(mark, nil, parse, func(cfg *mihomoCfg.Config, force bool) {
		applied = true
		if force || !want.Equal(cfg.General.Tun) {
			t.Errorf("reload force = %v, TUN settings = %+v, want %+v", force, cfg.General.Tun, want)
			return
		}
		executor.ApplyConfig(cfg, force)
	})
	if !applied || !want.Equal(listener.GetTunConf()) || !x.mihomoSession.runsSession(mark) {
		t.Fatal("reload did not preserve the applied TUN settings and session")
	}
}

// A direct flow stays up across a reset. A flow whose chain ends at a session
// server is closed. The group is named after the outbound, so the end that is
// read is the outbound.
func TestMihomoResetClosesServerFlowsOnly(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	mihomoTunnel.OnRunning()

	direct := &flowTracker{id: "direct-flow", chain: C.Chain{"DIRECT", "glitch"}}
	server := &flowTracker{id: "server-flow", chain: C.Chain{"proxy-0", "glitch"}}
	statistic.DefaultManager.Join(direct)
	statistic.DefaultManager.Join(server)
	t.Cleanup(func() {
		_ = direct.Close()
		_ = server.Close()
	})

	parse := func() (*mihomoCfg.Config, error) {
		if mihomoTunnel.Status() == mihomoTunnel.Suspend {
			t.Error("tunnel suspended while parsing")
		}
		return mihomoCfg.Parse([]byte(mihomoTeardownConfig))
	}
	var x CoreController
	mark := x.sessionGen.Load()
	x.mihomoSession.up(mark)
	x.resetMihomoConnections(mark, []string{"proxy-0"}, parse, func(cfg *mihomoCfg.Config, force bool) {
		if mihomoTunnel.Status() != mihomoTunnel.Suspend {
			t.Errorf("tunnel status %s during the swap", mihomoTunnel.Status())
		}
		executor.ApplyConfig(cfg, force)
	})
	if direct.closed.Load() {
		t.Fatal("direct flow closed by reset")
	}
	if !server.closed.Load() {
		t.Fatal("server flow survived the reset")
	}
}

func TestMihomoResetParseErrorDoesNotSuspend(t *testing.T) {
	mihomoTunnel.OnRunning()
	t.Cleanup(func() { mihomoTunnel.OnRunning() })

	var x CoreController
	mark := x.sessionGen.Load()
	x.mihomoSession.up(mark)
	parsed := false
	applied := false
	x.resetMihomoConnections(mark, []string{"proxy-0"}, func() (*mihomoCfg.Config, error) {
		parsed = true
		if mihomoTunnel.Status() != mihomoTunnel.Running {
			t.Errorf("tunnel status %s while parsing", mihomoTunnel.Status())
		}
		return nil, errors.New("bad config")
	}, func(*mihomoCfg.Config, bool) { applied = true })
	if !parsed || applied {
		t.Fatalf("parsed %v, applied %v", parsed, applied)
	}
	if mihomoTunnel.Status() != mihomoTunnel.Running {
		t.Fatalf("tunnel status %s after a parse error", mihomoTunnel.Status())
	}
}

type flowTracker struct {
	id     string
	chain  C.Chain
	closed atomic.Bool
}

func (f *flowTracker) ID() string { return f.id }

func (f *flowTracker) Close() error {
	if !f.closed.Swap(true) {
		statistic.DefaultManager.Leave(f)
	}
	return nil
}

func (f *flowTracker) Info() *statistic.TrackerInfo {
	return &statistic.TrackerInfo{Chain: f.chain}
}

func (f *flowTracker) Chains() C.Chain { return f.chain }

func (f *flowTracker) ProviderChains() C.Chain { return nil }

func (f *flowTracker) AppendToChains(C.ProxyAdapter) {}

func (f *flowTracker) RemoteDestination() string { return "" }
