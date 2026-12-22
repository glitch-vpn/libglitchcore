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

// countedRun is an engine that has carried as many bytes each way.
type countedRun uint64

func (c countedRun) traffic() (rx, tx uint64) { return uint64(c), uint64(c) }
func (countedRun) close()                     {}

func TestEngineTrafficLine_CarriesTheStatsLinkState(t *testing.T) {
	x := &CoreController{}
	previous := globalController.Swap(x)
	t.Cleanup(func() { globalController.Store(previous) })
	if got := EngineTrafficLine(); got != "" {
		t.Fatalf("with no engine running: %q", got)
	}
	current := x.standIn("xray", 0)
	current.run = countedRun(1)
	for _, tc := range []struct {
		state liveness.State
		want  string
	}{
		{liveness.StateUnknown, "1,1,"}, {liveness.StateUp, "1,1,up"}, {liveness.StateDown, "1,1,down"},
	} {
		current.linkState.Store(int32(tc.state))
		if got := EngineTrafficLine(); got != tc.want {
			t.Errorf("link state %v: %q, want %q", tc.state, got, tc.want)
		}
	}
}

// The service lets go of a session nobody owns once the core has nothing of it,
// so a start that takes its time must not read as nothing.
func TestEngineTrafficLine_SaysThatAStartIsInFlight(t *testing.T) {
	x := new(CoreController)
	replaceController(t, x)
	_, _, done, err := x.beginStart(engineStart{engine: "xray"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := EngineTrafficLine(); got != "starting" {
		t.Fatalf("during a start: %q", got)
	}
	done()
	if got := EngineTrafficLine(); got != "" {
		t.Fatalf("once the start returned with nothing up: %q", got)
	}
}
