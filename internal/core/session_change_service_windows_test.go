//go:build service && with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// A change before a user switch keeps the original starter, including when
// LocalSystem requested the change or the other engine takes over.
func TestServiceDispatchesASessionChange(t *testing.T) {
	home := testServiceHome(t)
	r := newChangeRig(t, "xray", "mihomo")
	replaceController(t, r.x)
	starter := pipeCaller{user: madeUpUserSID(t, "1001")}
	access := servedAccess(t, starter.user)
	startSession(access, starter.user)
	first := access.sessionStart.Load()
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	caller := pipeCaller{user: system}
	ask := func(engine string, opts map[string]string) int32 {
		t.Helper()
		request := r.request("B")
		delete(request.Opts, "geoAssetsDir")
		maps.Copy(request.Opts, opts)
		raw, _ := json.Marshal(request)
		mtu, _ := currentTun2SocksConfig()
		payload, _ := json.Marshal(map[string]any{"engineId": engine, "request": string(raw), "mtu": mtu})
		command := pipeCommand{Action: "engine_start", Payload: payload}
		resp := access.dispatch(command, caller)
		data, _ := resp.Data.(map[string]int32)
		if !resp.OK {
			t.Fatalf("the change was answered %q", resp.Error)
		}
		if access.sessionStart.Load() != first {
			t.Fatal("the change replaced the original session owner")
		}
		return data["result"]
	}
	if pong, _ := dispatchCommand(pipeCommand{Action: "ping"}).Data.(map[string]any); pong["sessionSwapId"] != true || pong["sessionSwapOf"] != true || pong["sessionSwapMayLack"] != true {
		t.Errorf("the service says %v of itself", pong)
	}

	r.events.forget()
	if result := ask("xray", map[string]string{"disableIPv6": "1"}); result != glitchCoreResultReplace {
		t.Errorf("a change of the tunnel = %d", result)
	}
	t.Run("of another session", func(t *testing.T) {
		relayLogs(t, 0)
		staged := func() []string {
			folders, err := filepath.Glob(filepath.Join(home.root, serviceSessionsFolder, "*"))
			if err != nil {
				t.Fatal(err)
			}
			return folders
		}
		lists := t.TempDir()
		if err := os.WriteFile(filepath.Join(lists, geoAssetFileNames[0]), []byte("made up"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := staged()
		for _, opts := range []map[string]string{{"geoAssetsDir": lists}, {"geoAssetsDir": t.TempDir()}} {
			opts[sessionSwapOfOption] = "another:1"
			if result := ask("xray", opts); result != glitchCoreResultReplace {
				t.Errorf("%v = %d", opts, result)
			}
			if after := staged(); !slices.Equal(after, before) {
				t.Errorf("%v staged geo files: %q, before %q", opts, after, before)
			}
		}
		r.requireEvents(t)
	})
	owned := serviceDataHome
	serviceDataHome = serviceHome{}
	result := ask("xray", nil)
	serviceDataHome = owned
	if result != glitchCoreResultError {
		t.Errorf("a change the service has no folder for = %d", result)
	}
	r.events.waitFor(t, swapFailed, 1)
	r.events.forget()
	if result := ask("xray", map[string]string{"routingTiers": "null"}); result != glitchCoreResultError {
		t.Errorf("a change with bad options = %d", result)
	}
	r.events.waitFor(t, swapFailed, 1)
	r.requireEvents(t, "switching xray>xray", "failed xray>xray start")
	if result := ask("xray", nil); result != glitchCoreResultSuccess {
		t.Fatalf("change = %d", result)
	}
	r.events.waitFor(t, swapSwitched, 1)
	direct, err := r.dial(netip.AddrPortFrom(changeTestDirect, 9000))
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	if _, _, err := askAnswering(direct, "open"); err != nil {
		t.Fatal(err)
	}
	if result := ask("mihomo", nil); result != glitchCoreResultSuccess {
		t.Fatalf("change = %d", result)
	}
	r.events.waitFor(t, swapSwitched, 2)
	requireChangeClosedTCP(t, direct)

	if r.x.activeEngineID() != "mihomo" {
		t.Fatal("the cross-engine change did not take effect")
	}
	if access.sessionStart.Load() != first {
		t.Fatal("the settled change replaced the original starter")
	}
	access.servedUser = madeUpUserSID(t, "1002")
	(&glitchService{access: access}).stopSessionOfAnotherUser()
	r.events.waitFor(t, "504", 1)
	r.requireNothingLeft(t)
}
