//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
)

// openFlows dials one flow through each outbound of config for the run's user.
func openFlows(t *testing.T, config *mihomoCfg.Config) map[string]C.Conn {
	t.Helper()
	flows := map[string]C.Conn{}
	for name, proxy := range config.Proxies {
		flow, err := proxy.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1"), DstIP: netip.MustParseAddr("203.0.113.7"), DstPort: 443})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		flows[name] = flow
	}
	return flows
}

func closedFlow(flow C.Conn) bool {
	_, err := flow.Write([]byte("x"))
	return err != nil
}

// pipeOutbound carries every flow over a pipe nobody reads past its close.
type pipeOutbound struct{ *outbound.Base }

func newPipeOutbound(name string, kind C.AdapterType) C.Proxy {
	return adapter.NewProxy(pipeOutbound{outbound.NewBase(outbound.BaseOption{Name: name, Type: kind})})
}

func (p pipeOutbound) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	here, there := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, there) }()
	return outbound.NewConn(here, p), nil
}

func everyLeaf() *mihomoCfg.Config {
	return &mihomoCfg.Config{Proxies: map[string]C.Proxy{
		"DIRECT":  newPipeOutbound("DIRECT", C.Direct),
		"REJECT":  newPipeOutbound("REJECT", C.Reject),
		"proxy-0": newPipeOutbound("proxy-0", C.Vless),
		"rt-a":    newPipeOutbound("rt-a", C.Vless),
		"rg-b-0":  newPipeOutbound("rg-b-0", C.Trojan),
	}}
}

// runningMihomo is the run mihomo holds a config of, with every kind of outbound,
// whose next config is made of raw.
func runningMihomo(t *testing.T, raw string) *mihomoRun {
	t.Helper()
	run := newMihomoRun(&engineSession{})
	run.home, run.config = mihomoHomeDir, everyLeaf()
	run.raw, _ = mihomoCfg.UnmarshalRawConfig([]byte(raw))
	run.followOutbounds(run.config)
	mihomoRuns = run
	t.Cleanup(func() { mihomoRuns = nil })
	return run
}

// A direct flow and a reject stay up across a reset. A flow to a server is
// closed: a pool member's, a routing-tier server's and a group's member's, and
// one whose dial comes back only after the reset.
func TestMihomoResetClosesServerFlowsOnly(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	run := runningMihomo(t, mihomoTeardownConfig)
	config := run.config
	flows := openFlows(t, config)

	run.resetConnections()

	for name, flow := range flows {
		toServer := name != "DIRECT" && name != "REJECT"
		if closedFlow(flow) != toServer {
			t.Errorf("%s closed = %v, want %v", name, !toServer, toServer)
		}
		_ = flow.Close()
	}
	if _, err := config.Proxies["rt-a"].DialContext(t.Context(), &C.Metadata{Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1")}); !errors.Is(err, errSessionEnded) {
		t.Errorf("a dial the reset overtook = %v, want it refused", err)
	}
}

// A stop is answered while another session's config is made: the reset it waits
// for gives up.
func TestMihomoReset_GivesWayToAStopWhileAConfigIsMade(t *testing.T) {
	run := runningMihomo(t, mihomoTeardownConfig)
	mihomoParseMu.Lock()
	defer mihomoParseMu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); run.resetConnections() }()
	time.Sleep(20 * time.Millisecond)
	run.session.over.Store(true)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the reset waits for the config")
	}
}

func TestMihomoResetParseErrorDoesNotSuspend(t *testing.T) {
	mihomoTunnel.OnRunning()
	t.Cleanup(func() { mihomoTunnel.OnRunning() })
	run := runningMihomo(t, "rules: [NO-SUCH-RULE]")
	config := run.config
	flows := openFlows(t, config)

	run.resetConnections()

	if mihomoTunnel.Status() != mihomoTunnel.Running {
		t.Fatalf("tunnel status %s after a parse error", mihomoTunnel.Status())
	}
	for name, flow := range flows {
		if closedFlow(flow) {
			t.Errorf("%s was closed for a config that did not parse", name)
		}
		_ = flow.Close()
	}
}
