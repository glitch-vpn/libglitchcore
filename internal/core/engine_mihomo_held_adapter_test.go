//go:build !no_mihomo && (no_xray || !with_tun2socks)

package core

import (
	"strings"
	"testing"
	"time"
)

// The EngineError status text identifies the held adapter as the reason for refusal.
func TestMihomoStart_AHeldAdapterNameStopsTheStartWithTheReason(t *testing.T) {
	k := startAdapterKeeper(&desktopAdapterGate, func() (keptAdapter, error) { return nil, errAdapterHeld })
	<-k.done
	desktopKeeper.Store(k)
	t.Cleanup(func() { desktopKeeper.Store(nil); k.close() })

	refusal := make(chan string, 1)
	setStatusSink(func(code int32, message string) {
		if code == EngineError {
			select {
			case refusal <- message:
			default:
			}
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })

	x := &CoreController{}
	if result := x.HandleMihomoStart(EngineStartRequest{Config: "socks5://127.0.0.1:1080"}); result != glitchCoreResultSuccess {
		t.Fatalf("start request returned %d", result)
	}
	select {
	case message := <-refusal:
		if !strings.HasPrefix(message, "[mihomo] Adapter held: ") || !strings.Contains(message, errAdapterHeld.Error()) {
			t.Fatalf("unexpected start refusal: %q", message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("start did not report EngineError")
	}
	release, err := desktopAdapterGate.claim(time.Second)
	if err != nil {
		t.Fatalf("the gate stayed held after the refusal: %v", err)
	}
	release()
}
