//go:build !no_mihomo

package core

import (
	"errors"
	"os"
	"testing"
)

func mihomoProxyStart(t *testing.T, home string) (EngineStartRequest, string) {
	t.Helper()
	port, addr := loopbackProxyPort(t)
	return EngineStartRequest{
		Config: mihomoSessionTestLink,
		Opts: map[string]string{
			"proxyPort":         port,
			"proxyUser":         proxyTestUser,
			"proxyPass":         proxyTestPass,
			"geoAssetsDir":      home,
			"resolveExternalIp": "0",
			"livenessSec":       "300",
		},
	}, addr
}

const mihomoSessionTestLink = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:9?security=none&type=tcp#t"

// mihomo keeps cache.db open inside its home dir, so the dir outlives the test.
func mihomoSessionHome(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "glitch-mihomo-session-test")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func newMihomoSessionController(t *testing.T) *CoreController {
	t.Helper()
	x := &CoreController{}
	t.Cleanup(x.closeCurrent)
	return x
}

func TestMihomoStop_TakenWhileALaterStartWaits(t *testing.T) {
	x := newMihomoSessionController(t)
	req, _ := mihomoProxyStart(t, mihomoSessionHome(t))
	queuedStopScenario(t, x, "mihomo", x.HandleMihomoStart, x.HandleMihomoStop, req)
}

func TestMihomoStop_ReportsDisconnectedOnceTheStartItEndedReturned(t *testing.T) {
	x := newMihomoSessionController(t)
	req, _ := mihomoProxyStart(t, mihomoSessionHome(t))
	stopDuringStartScenario(t, x, "mihomo", x.HandleMihomoStart, x.HandleMihomoStop, x.HandleMihomoIsRunning, req)
}

func TestMihomoStop_LeavesDisconnectedToALaterStartThatComesUpFirst(t *testing.T) {
	skipWhereMihomoRaces(t)
	x := newMihomoSessionController(t)
	home := mihomoSessionHome(t)
	reqA, _ := mihomoProxyStart(t, home)
	reqB, _ := mihomoProxyStart(t, home)
	laterStartScenario(t, x, "mihomo", x.HandleMihomoStart, x.HandleMihomoStop, x.HandleMihomoStart,
		func() bool { return x.runsUnder("mihomo", 1) }, reqA, reqB)
}

func TestMihomoStop_DoesNotWaitForAStartBegunAfterIt(t *testing.T) {
	skipWhereMihomoRaces(t)
	x := newMihomoSessionController(t)
	home := mihomoSessionHome(t)
	reqA, _ := mihomoProxyStart(t, home)
	reqB, _ := mihomoProxyStart(t, home)
	stopNotWaitingForLaterStartScenario(t, x, "mihomo", x.HandleMihomoStart, x.HandleMihomoStop, reqA, reqB)
}

func TestMihomoStart_IsCountedBeforeItAnnouncesConnecting(t *testing.T) {
	skipWhereMihomoRaces(t)
	x := newMihomoSessionController(t)
	home := mihomoSessionHome(t)
	reqA, _ := mihomoProxyStart(t, home)
	reqB, _ := mihomoProxyStart(t, home)
	connectingAnnouncedAfterTheStartIsCountedScenario(t, x, "mihomo", x.HandleMihomoStart, x.HandleMihomoStop, reqA, reqB)
}

func TestMihomoStart_ReplacesTheInstanceOfAStoppedSession(t *testing.T) {
	skipWhereMihomoRaces(t)
	x := newMihomoSessionController(t)
	home := mihomoSessionHome(t)
	reqA, addrA := mihomoProxyStart(t, home)
	reqB, addrB := mihomoProxyStart(t, home)

	replaceScenario(t, x, "mihomo", x.HandleMihomoStart, x.HandleMihomoStop, reqA, reqB)

	if !proxyAnswers(addrB) {
		t.Fatal("B's proxy is not up")
	}
	if proxyAnswers(addrA) {
		t.Fatal("A's proxy still answers")
	}
}

func TestMihomoStop_LeavesTheInstanceOfALaterStart(t *testing.T) {
	x := &CoreController{}
	x.standIn("mihomo", 2)

	if err := x.closeSessionBefore("mihomo", 2); !errors.Is(err, errStopSuperseded) {
		t.Fatalf("stop of generation 2 over an instance started under 2: %v", err)
	}
	if !x.runs("mihomo") {
		t.Fatal("the stop marked the later session's engine stopped")
	}
}
