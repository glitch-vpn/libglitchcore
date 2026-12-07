//go:build !no_mihomo

package core

import (
	"testing"

	mihomoCfg "github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener"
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
	x.resetMihomoConnections(mark, parse, func(cfg *mihomoCfg.Config, force bool) {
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
