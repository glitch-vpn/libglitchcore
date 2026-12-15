//go:build !no_xray && !with_tun2socks

package core

import (
	"errors"
	"strings"
	"testing"

	tun "github.com/metacubex/sing-tun"
)

func TestXrayStart_ReportsHeldAdapter(t *testing.T) {
	k := startAdapterKeeper(&desktopAdapterGate, func() (keptAdapter, error) { return nil, errAdapterHeld })
	if k == nil {
		t.Fatal("could not start the adapter keeper")
	}
	<-k.done
	previousKeeper := desktopKeeper.Swap(k)
	t.Cleanup(func() {
		desktopKeeper.Store(previousKeeper)
		k.close()
	})

	previousNewTunDevice := newTunDevice
	newTunDevice = func(tun.Options) (tun.Tun, error) {
		return nil, errors.New("unexpected TUN device open")
	}
	t.Cleanup(func() { newTunDevice = previousNewTunDevice })

	refusals := collectEvents(t, EngineError)
	x := &CoreController{}
	startGen := x.sessionGen.Load()
	t.Cleanup(func() { x.xraySession.awaitStartsBefore(startGen + 1) })
	if result := x.HandleXrayStart(EngineStartRequest{Config: xraySessionTestLink}); result != glitchCoreResultSuccess {
		t.Fatalf("start request returned %d", result)
	}
	waitFor(t, "EngineError", func() bool { return len(refusals()) > 0 })
	if message := refusals()[0]; !strings.HasPrefix(message, "[Xray] Adapter held: ") {
		t.Fatalf("unexpected start refusal: %q", message)
	}
}
