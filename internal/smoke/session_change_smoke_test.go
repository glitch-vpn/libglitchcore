//go:build integration

package smoke

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

// A proxy session has no tunnel to keep, so a change over it is answered with
// a replace and touches nothing: the session runs on and no event is sent. The
// change under a tunnel, with its events, needs a device and is tested in
// internal/core (session_change_test.go).
func TestSmoke_AChangeOverAProxySessionAsksForAReplace(t *testing.T) {
	var capabilities struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal([]byte(core.Capabilities()), &capabilities); err != nil {
		t.Fatal(err)
	}
	t.Logf("sessionSwapId = %v", slices.Contains(capabilities.Features, "sessionSwapId"))

	core.Initialize()
	ev := captureEvents(t)
	engine := smokeEngines[0]
	startEngineInProxyMode(t, engine, "socks5://127.0.0.1:9#first", nil, nil)
	ev.waitFor(t, core.EngineConnected, 30*time.Second)
	before := len(ev.all(core.EngineDisconnecting)) + len(ev.all(core.EngineError))

	result := core.EngineStart(engine, core.EngineStartRequest{
		Config: "socks5://127.0.0.1:9#second",
		Opts:   map[string]string{"swap": "1", "swapId": "proxy", "geoAssetsDir": smokeAssetDir},
	})
	if result != core.ResultReplace {
		t.Errorf("the change was answered %d, want %d", result, core.ResultReplace)
	}
	time.Sleep(200 * time.Millisecond)
	if core.EngineIsRunning(engine) != core.ResultSuccess {
		t.Error("the session is gone")
	}
	if events := ev.all(core.SessionSwapEvent); len(events) != 0 {
		t.Errorf("the change said %v", events)
	}
	if after := len(ev.all(core.EngineDisconnecting)) + len(ev.all(core.EngineError)); after != before {
		t.Error("the session was told to end")
	}
}
