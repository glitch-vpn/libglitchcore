//go:build service && with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"encoding/json"
	"maps"
	"net/netip"
	"testing"
	"time"
)

// The service carries a change's result in its answer, and takes down who
// started the session only where the change was taken.
func TestServiceDispatchesASessionChange(t *testing.T) {
	testServiceHome(t)
	shortDrain(t, 100*time.Millisecond)
	r := newChangeRig(t, "xray")
	replaceController(t, r.x)
	starter := pipeCaller{user: madeUpUserSID(t, "1001")}
	access := servedAccess(t, starter.user)
	startSession(access, starter.user)
	first := access.sessionStart.Load()
	ask := func(opts map[string]string) int32 {
		t.Helper()
		request := r.request("B")
		delete(request.Opts, "geoAssetsDir")
		maps.Copy(request.Opts, opts)
		raw, _ := json.Marshal(request)
		mtu, _ := currentTun2SocksConfig()
		payload, _ := json.Marshal(map[string]any{"engineId": "xray", "request": string(raw), "mtu": mtu})
		command := pipeCommand{Action: "engine_start", Payload: payload}
		resp := dispatchCommand(command)
		data, _ := resp.Data.(map[string]int32)
		if !resp.OK {
			t.Fatalf("the change was answered %q", resp.Error)
		}
		if !resp.keepsSession {
			access.noteSession(command, starter)
		}
		return data["result"]
	}
	if pong, _ := dispatchCommand(pipeCommand{Action: "ping"}).Data.(map[string]any); pong["sessionSwap"] != true {
		t.Errorf("the service says %v of itself", pong)
	}

	r.events.forget()
	if result := ask(map[string]string{"disableIPv6": "1"}); result != glitchCoreResultReplace {
		t.Errorf("a change of the tunnel = %d", result)
	}
	if result := ask(map[string]string{"routingTiers": "null"}); result != glitchCoreResultError {
		t.Errorf("a change with bad options = %d", result)
	}
	r.events.waitFor(t, swapFailed, 1)
	r.requireEvents(t, "switching xray>xray", "failed xray>xray start")
	if access.sessionStart.Load() != first {
		t.Error("a change that was not taken was recorded as a session's start")
	}
	if result := ask(nil); result != glitchCoreResultSuccess {
		t.Fatalf("change = %d", result)
	}
	r.events.waitFor(t, swapSwitched, 1)
	if access.sessionStart.Load() == first {
		t.Error("the change that was taken is not recorded")
	}
	// The service gives each start a folder of its own, which is no other rule:
	// a direct connection goes on through the next change.
	direct, err := r.dial(netip.AddrPortFrom(changeTestDirect, 9000))
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	if _, _, err := askAnswering(direct, "open"); err != nil {
		t.Fatal(err)
	}
	if result := ask(nil); result != glitchCoreResultSuccess {
		t.Fatalf("change = %d", result)
	}
	r.events.waitFor(t, swapSwitched, 2)
	time.Sleep(3 * sessionDrain)
	if by, _, err := askAnswering(direct, "still"); err != nil || by != "direct" {
		t.Errorf("the direct connection was answered by %q, %v", by, err)
	}

	// The record can name an engine whose change failed: whatever runs is what
	// another user's turn stops.
	stopRunningEngine("mihomo")
	r.events.waitFor(t, "504", 1)
	r.requireNothingLeft(t)
}
