//go:build !no_xray && !no_mihomo

package core

import "testing"

// A stop of one engine leaves Disconnected to a later start of the other, which
// is the server switch that crosses engines.
func TestXrayStop_LeavesDisconnectedToALaterMihomoStart(t *testing.T) {
	skipWhereMihomoRaces(t)
	x := newMihomoSessionController(t)
	reqA, _ := xrayProxyStart(t)
	reqB, _ := mihomoProxyStart(t, mihomoSessionHome(t))
	laterStartScenario(t, x, "xray", x.HandleXrayStart, x.HandleXrayStop, x.HandleMihomoStart,
		func() bool { return x.runsUnder("mihomo", 1) }, reqA, reqB)
}

// An earlier session's xray start still in flight does not hide the mihomo
// instance that is up: the replay reports the engine whose instance exists,
// whatever order the engines are looked at in.
func TestReplaySession_PrefersTheEngineThatIsUp(t *testing.T) {
	skipWhereMihomoRaces(t)
	x := newMihomoSessionController(t)
	life := recordLifecycle(t)
	start := engineStart{engine: "xray"}
	x.starts.begin(start)
	t.Cleanup(func() { x.starts.end(start) })
	x.standIn("mihomo", x.sessionGen.Load()).connectedAtUnixMs.Store(1)

	const replays = 50
	for range replays {
		if !x.replaySession() {
			t.Fatal("the replay saw no engine")
		}
	}
	if n := life.count(EngineConnected); n != replays {
		t.Fatalf("connected reported for %d of %d replays", n, replays)
	}
}
