package core

import (
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
)

// A start or a stop holds coreMutex for its whole run, minutes when a stop
// hangs; the Android notification reads traffic every second through JNI.
func readTrafficWhileTheCoreIsHeld(t *testing.T, x *CoreController) (rx, tx uint64, running bool) {
	t.Helper()
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	type reading struct {
		rx, tx  uint64
		running bool
	}
	read := make(chan reading, 1)
	go func() {
		rx, tx, running := x.readEngineTraffic()
		read <- reading{rx, tx, running}
	}()
	select {
	case r := <-read:
		return r.rx, r.tx, r.running
	case <-time.After(2 * time.Second):
		t.Fatal("traffic read waited on coreMutex")
		return 0, 0, false
	}
}

type staticTrafficEngine struct{}

func (staticTrafficEngine) ID() string { return "static-traffic" }
func (staticTrafficEngine) Start(*CoreController, EngineStartRequest) int32 {
	return glitchCoreResultError
}
func (staticTrafficEngine) Stop(*CoreController) int32                     { return glitchCoreResultError }
func (staticTrafficEngine) IsRunning(*CoreController) int32                { return glitchCoreResultError }
func (staticTrafficEngine) Traffic(*CoreController) (uint64, uint64, bool) { return 1, 1, true }

func TestEngineTrafficLine_CarriesTheStatsLinkState(t *testing.T) {
	x := &CoreController{}
	previous := globalController.Swap(x)
	t.Cleanup(func() { globalController.Store(previous) })
	if got := EngineTrafficLine(); got != "" {
		t.Fatalf("with no engine running: %q", got)
	}
	registerEngine(staticTrafficEngine{})
	t.Cleanup(func() { delete(engineRegistry, "static-traffic") })
	for _, tc := range []struct {
		state liveness.State
		want  string
	}{
		{liveness.StateUnknown, "1,1,"}, {liveness.StateUp, "1,1,up"}, {liveness.StateDown, "1,1,down"},
	} {
		x.linkState.Store(int32(tc.state))
		if got := EngineTrafficLine(); got != tc.want {
			t.Errorf("link state %v: %q, want %q", tc.state, got, tc.want)
		}
	}
}
