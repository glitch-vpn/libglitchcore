//go:build !no_xray && !no_mihomo

package core

import "testing"

// The other engine's start is refused while an engine's stop is still pending
// and accepted once it has finished. Both run in proxy mode, so no adapter
// exists here: what keeps a start from creating the desktop adapter while the
// last one's Close is running is desktopAdapterGate
// (xray_tun_adapter_test.go).
func TestEngineSwitch_NoStartBeforeTheOldEngineStopped(t *testing.T) {
	skipWhereMihomoRaces(t)
	home := mihomoSessionHome(t)
	t.Run("xray to mihomo", func(t *testing.T) {
		x := newMihomoSessionController(t)
		t.Cleanup(func() {
			x.coreMutex.Lock()
			defer x.coreMutex.Unlock()
			x.xrayStopLocked()
		})
		xrayReq, xrayAddr := xrayProxyStart(t)
		mihomoReq, mihomoAddr := mihomoProxyStart(t, home)
		life := recordLifecycle(t)

		if res := x.HandleXrayStart(xrayReq); res != glitchCoreResultSuccess {
			t.Fatalf("xray start = %d", res)
		}
		life.waitFor(t, EngineConnected, 1)

		releaseStop := holdStops(t, "xray")
		if res := x.HandleXrayStop(); res != glitchCoreResultSuccess {
			t.Fatalf("xray stop = %d", res)
		}
		if res := x.HandleMihomoStart(mihomoReq); res == glitchCoreResultSuccess {
			t.Fatal("mihomo started while xray's stop had not closed its adapter")
		}
		if life.count(EngineConflictOtherCore) != 1 || listens(mihomoAddr) {
			t.Fatalf("lifecycle %v, mihomo listening %v: want the start refused", life.snapshot(), listens(mihomoAddr))
		}
		releaseStop()
		life.waitFor(t, EngineDisconnected, 1)
		if x.xraySession.running.Load() || listens(xrayAddr) {
			t.Fatal("xray still runs after its stop was reported")
		}

		if res := x.HandleMihomoStart(mihomoReq); res != glitchCoreResultSuccess {
			t.Fatalf("mihomo start after xray stopped = %d", res)
		}
		life.waitFor(t, EngineConnected, 2)
	})

	t.Run("mihomo to xray", func(t *testing.T) {
		x := newMihomoSessionController(t)
		t.Cleanup(func() {
			x.coreMutex.Lock()
			defer x.coreMutex.Unlock()
			x.xrayStopLocked()
		})
		xrayReq, xrayAddr := xrayProxyStart(t)
		mihomoReq, mihomoAddr := mihomoProxyStart(t, home)
		life := recordLifecycle(t)

		if res := x.HandleMihomoStart(mihomoReq); res != glitchCoreResultSuccess {
			t.Fatalf("mihomo start = %d", res)
		}
		life.waitFor(t, EngineConnected, 1)

		releaseStop := holdStops(t, "mihomo")
		if res := x.HandleMihomoStop(); res != glitchCoreResultSuccess {
			t.Fatalf("mihomo stop = %d", res)
		}
		if res := x.HandleXrayStart(xrayReq); res == glitchCoreResultSuccess {
			t.Fatal("xray started while mihomo's stop had not closed its adapter")
		}
		if life.count(EngineConflictOtherCore) != 1 || listens(xrayAddr) {
			t.Fatalf("lifecycle %v, xray listening %v: want the start refused", life.snapshot(), listens(xrayAddr))
		}
		releaseStop()
		life.waitFor(t, EngineDisconnected, 1)
		if x.mihomoSession.running.Load() || listens(mihomoAddr) {
			t.Fatal("mihomo still runs after its stop was reported")
		}

		if res := x.HandleXrayStart(xrayReq); res != glitchCoreResultSuccess {
			t.Fatalf("xray start after mihomo stopped = %d", res)
		}
		life.waitFor(t, EngineConnected, 2)
	})
}

// Both engines' own starts and stops move the hold between sessions: it stands
// while the old one is gone and the new one is not up.
func TestEngineSwitch_HoldsTheTrafficInBetween(t *testing.T) {
	skipWhereMihomoRaces(t)
	home := mihomoSessionHome(t)
	x := newMihomoSessionController(t)
	t.Cleanup(func() {
		x.coreMutex.Lock()
		defer x.coreMutex.Unlock()
		x.xrayStopLocked()
	})
	f := useFakeReplaceFilters(t)
	life := recordLifecycle(t)
	starts := map[string]func() int32{
		"xray": func() int32 {
			req, _ := xrayProxyStart(t)
			return x.HandleXrayStart(req)
		},
		"mihomo": func() int32 {
			req, _ := mihomoProxyStart(t, home)
			return x.HandleMihomoStart(req)
		},
	}
	stops := map[string]func() int32{"xray": x.HandleXrayStop, "mihomo": x.HandleMihomoStop}

	if res := starts["xray"](); res != glitchCoreResultSuccess {
		t.Fatalf("first start = %d", res)
	}
	life.waitFor(t, EngineConnected, 1)
	running := "xray"
	for i, next := range []string{"mihomo", "mihomo", "xray", "xray"} {
		askReplaceHold(t, 30)
		if res := stops[running](); res != glitchCoreResultSuccess {
			t.Fatalf("%s stop = %d", running, res)
		}
		life.waitFor(t, EngineDisconnected, i+1)
		release := holdStarts(t, next)
		if res := starts[next](); res != glitchCoreResultSuccess {
			t.Fatalf("%s start = %d", next, res)
		}
		if !f.holds() {
			t.Fatalf("%s to %s: nothing held between the sessions", running, next)
		}
		release(int64(i + 1))
		life.waitFor(t, EngineConnected, i+2)
		if f.holds() {
			t.Fatalf("%s to %s: still held once connected", running, next)
		}
		running = next
	}
}
