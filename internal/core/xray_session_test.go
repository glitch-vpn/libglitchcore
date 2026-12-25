//go:build !no_xray

package core

import (
	"errors"
	"slices"
	"testing"
)

const xraySessionTestLink = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:9?security=none&type=tcp#t"

func xrayProxyStart(t *testing.T) (EngineStartRequest, string) {
	t.Helper()
	t.Setenv("GLITCH_SOCKS_READY_TIMEOUT_SEC", "20")
	port, addr := loopbackProxyPort(t)
	return EngineStartRequest{
		Config: xraySessionTestLink,
		Opts: map[string]string{
			"proxyPort": port, "proxyUser": proxyTestUser, "proxyPass": proxyTestPass,
			"resolveExternalIp": "0", "livenessSec": "300",
		},
	}, addr
}

func TestXrayStop_TakenWhileALaterStartWaits(t *testing.T) {
	x := &CoreController{}
	queuedStopScenario(t, x, "xray", x.HandleXrayStart, x.HandleXrayStop,
		EngineStartRequest{Config: xraySessionTestLink})
}

func TestXrayStop_ReportsDisconnectedOnceTheStartItEndedReturned(t *testing.T) {
	x := &CoreController{}
	stopDuringStartScenario(t, x, "xray", x.HandleXrayStart, x.HandleXrayStop, x.HandleXrayIsRunning,
		EngineStartRequest{Config: xraySessionTestLink})
}

func newXraySessionController(t *testing.T) *CoreController {
	t.Helper()
	x := &CoreController{}
	t.Cleanup(x.closeCurrent)
	return x
}

func TestXrayStop_LeavesDisconnectedToALaterStartThatComesUpFirst(t *testing.T) {
	x := newXraySessionController(t)
	reqA, _ := xrayProxyStart(t)
	reqB, _ := xrayProxyStart(t)
	laterStartScenario(t, x, "xray", x.HandleXrayStart, x.HandleXrayStop, x.HandleXrayStart,
		func() bool { return x.runsUnder("xray", 1) }, reqA, reqB)
}

func TestXrayStop_DoesNotWaitForAStartBegunAfterIt(t *testing.T) {
	x := newXraySessionController(t)
	reqA, _ := xrayProxyStart(t)
	reqB, _ := xrayProxyStart(t)
	stopNotWaitingForLaterStartScenario(t, x, "xray", x.HandleXrayStart, x.HandleXrayStop, reqA, reqB)
}

func TestXrayStart_IsCountedBeforeItAnnouncesConnecting(t *testing.T) {
	x := newXraySessionController(t)
	reqA, _ := xrayProxyStart(t)
	reqB, _ := xrayProxyStart(t)
	connectingAnnouncedAfterTheStartIsCountedScenario(t, x, "xray", x.HandleXrayStart, x.HandleXrayStop, reqA, reqB)
}

// A sink registered while a start waits for the core replays the session as
// connecting, since its engine is not up.
func TestReplaySession_ReportsConnectedOnlyForAnEngineThatIsUp(t *testing.T) {
	x := newXraySessionController(t)
	life := recordLifecycle(t)
	release := holdStarts(t, "xray")
	req, _ := xrayProxyStart(t)
	if res := x.HandleXrayStart(req); res != glitchCoreResultSuccess {
		t.Fatalf("start = %d", res)
	}

	if !x.replaySession() {
		t.Fatal("the replay did not see the engine that is starting")
	}
	if got := life.snapshot(); !slices.Equal(got, []int32{EngineConnecting, EngineConnecting}) {
		t.Fatalf("lifecycle %v: want connecting from the start and from the replay", got)
	}

	x.standIn("xray", x.sessionGen.Load()).connectedAtUnixMs.Store(1)
	if !x.replaySession() || life.count(EngineConnected) != 1 {
		t.Fatalf("lifecycle %v: want connected for the engine that is up", life.snapshot())
	}
	x.current.Store(nil)
	x.HandleXrayStop()
	release(0)
	waitStartsInFlight(t, x, "xray", 0)
}

func TestXrayStart_ReplacesTheInstanceOfAStoppedSession(t *testing.T) {
	x := &CoreController{}
	t.Cleanup(x.closeCurrent)
	reqA, addrA := xrayProxyStart(t)
	reqB, addrB := xrayProxyStart(t)

	replaceScenario(t, x, "xray", x.HandleXrayStart, x.HandleXrayStop, reqA, reqB)

	if !proxyAnswers(addrB) {
		t.Fatal("B's proxy is not up")
	}
	if proxyAnswers(addrA) {
		t.Fatal("A's proxy still answers")
	}
}

// A stop queued behind a later start that got the lock first must not close
// the instance that start brought up: its loops keep reading it.
func TestXrayStop_LeavesTheInstanceOfALaterStart(t *testing.T) {
	x := &CoreController{}
	x.standIn("xray", 2)

	if err := x.closeSessionBefore("xray", 2); !errors.Is(err, errStopSuperseded) {
		t.Fatalf("stop of generation 2 over an instance started under 2: %v", err)
	}
	if !x.runs("xray") {
		t.Fatal("the stop marked the later session's engine stopped")
	}
}

// The start copies the TUN fd in the FFI call, before it waits for the lock:
// by the time it would get there the caller may have closed that fd and its
// number gone to something else. A start that gives up closes its copy.
func TestXrayStart_CopiesTheTunFdInTheCall(t *testing.T) {
	copies := standInTunCopies(t)
	logs := captureLogs(t, 1)
	release := holdStarts(t, "xray")
	x := &CoreController{}

	if res := x.HandleXrayStart(EngineStartRequest{Config: xraySessionTestLink, TunFD: 7}); res != glitchCoreResultSuccess {
		t.Fatalf("start = %d", res)
	}
	if dups, _ := copies.snapshot(); dups[7] != 1 {
		t.Fatalf("copies of fd 7 made in the call = %d, want 1", dups[7])
	}
	if res := x.HandleXrayStop(); res != glitchCoreResultSuccess {
		t.Fatalf("stop = %d", res)
	}
	release(0)
	waitStartsGivenUp(t, logs, 1)
	waitStartsInFlight(t, x, "xray", 0)

	if _, closed := copies.snapshot(); len(closed) != 1 || closed[0] != 1007 {
		t.Fatalf("closed %v, want the start's copy 1007 once", closed)
	}
}
