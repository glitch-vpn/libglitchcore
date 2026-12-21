//go:build !no_mihomo

package core

import (
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

// What a session shows is what its servers carried, the ones a route names
// among them. Liveness asks of the main exit alone, and a probe or a group's
// health check is in neither.
func TestMihomoTraffic_CountsWhatTheServersCarried(t *testing.T) {
	run := newMihomoRun(&engineSession{})
	run.exit = []string{"proxy-0"}
	config := everyLeaf()
	run.followOutbounds(config)
	for name, flow := range openFlows(t, config) {
		n := map[string]int{"proxy-0": 100, "rt-a": 10, "rg-b-0": 1}[name]
		if n == 0 {
			n = 5000
		}
		if _, err := flow.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		_ = flow.Close()
	}
	for _, own := range []*C.Metadata{{Type: C.INNER, SrcIP: netip.MustParseAddr("198.18.0.1")}, {Type: C.HTTP}} {
		probe, err := config.Proxies["proxy-0"].DialContext(t.Context(), own)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = probe.Write(make([]byte, 5000))
		_ = probe.Close()
	}

	if _, tx := run.traffic(); tx != 111 {
		t.Errorf("the session sent %d bytes, want 111", tx)
	}
	if _, tx := run.carried.byExit(); tx != 100 {
		t.Errorf("the main exit sent %d bytes, want 100", tx)
	}
	if len(run.flows.open) != 0 {
		t.Errorf("%d closed flows are kept", len(run.flows.open))
	}
}

// Counters and flows belong to the run that opened them.
func TestMihomoFlows_OfTwoSessionsDoNotMix(t *testing.T) {
	open := func() (*mihomoRun, map[string]C.Conn) {
		run := newMihomoRun(&engineSession{})
		run.exit = []string{"proxy-0"}
		config := everyLeaf()
		run.followOutbounds(config)
		return run, openFlows(t, config)
	}
	older, olderFlows := open()
	newer, newerFlows := open()
	_, _ = olderFlows["proxy-0"].Write(make([]byte, 70))
	_, _ = newerFlows["proxy-0"].Write(make([]byte, 3))
	older.flows.end(everyFlow)
	for name, flow := range olderFlows {
		if !closedFlow(flow) {
			t.Errorf("%s of the ended session stands", name)
		}
	}
	if _, tx := newer.traffic(); tx != 3 {
		t.Errorf("the newer session sent %d bytes, want 3", tx)
	}
	for name, flow := range newerFlows {
		if closedFlow(flow) {
			t.Errorf("%s went with the other session", name)
		}
		_ = flow.Close()
	}
}
