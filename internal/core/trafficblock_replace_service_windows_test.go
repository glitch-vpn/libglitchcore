//go:build service && windows

package core

import (
	"encoding/json"
	"testing"
	"time"
)

func dispatchedHold(t *testing.T, request string) int32 {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{"request": request})
	resp := dispatchCommand(pipeCommand{Action: "set_traffic_block", Payload: payload})
	data, _ := resp.Data.(map[string]int32)
	if !resp.OK {
		t.Fatalf("%s: %s", request, resp.Error)
	}
	return data["result"]
}

func TestServiceDispatchReplaceHold(t *testing.T) {
	Initialize()
	f := useFakeReplaceFilters(t)
	if code := dispatchedHold(t, `{"holdSeconds":31}`); code != trafficBlockBadRequest || f.holds() {
		t.Fatalf("a hold over the limit = %d, held %t", code, f.holds())
	}
	if code := dispatchedHold(t, `{"holdSeconds":10,"localNetworks":true}`); code != ResultSuccess {
		t.Fatalf("hold = %d", code)
	}
	f.want(t, "lay 1 local=true")
	if code := dispatchedHold(t, `{"holdSeconds":0}`); code != ResultSuccess {
		t.Fatalf("the caller's end = %d", code)
	}
	f.want(t, "lay 1 local=true", "lift 1")

	f.err = errTrafficBlockNeedsRestart
	if code := dispatchedHold(t, `{"holdSeconds":10}`); code != trafficBlockNeedsRestart {
		t.Fatalf("a hold with no service SID = %d", code)
	}
}

func TestServiceEndsTheReplaceHoldWithARefusedStart(t *testing.T) {
	Initialize()
	f := useFakeReplaceFilters(t)
	for _, payload := range []string{
		`{"engineId":"xray","request":"not a request"}`,
		`{"engineId":"no such engine","request":"{}"}`,
	} {
		askReplaceHold(t, 10)
		if resp := dispatchCommand(pipeCommand{Action: "engine_start", Payload: json.RawMessage(payload)}); resp.OK {
			t.Fatalf("%s was taken", payload)
		}
		if f.holds() {
			t.Fatalf("%s: the hold outlived the refused start", payload)
		}
	}
}

func TestRepairEndsTheReplaceHold(t *testing.T) {
	Initialize()
	f := useFakeReplaceFilters(t)
	previous := performTrafficBlockSync
	performTrafficBlockSync = func() error { return nil }
	t.Cleanup(func() { performTrafficBlockSync = previous })
	askReplaceHold(t, 10)
	dispatchCommand(pipeCommand{Action: "sync_traffic_block"})
	if f.holds() {
		t.Fatal("the hold outlived a repair")
	}
}

func TestReplaceHoldEndsWithTheUserWhoAskedForIt(t *testing.T) {
	t.Run("another user is served", func(t *testing.T) {
		f := useFakeReplaceFilters(t)
		first := madeUpUserSID(t, "1001")
		recordEngineStops(t)
		service := servedService(t, first)
		startSession(service.access, first)
		askReplaceHold(t, 10)
		service.access.changeServedUser(madeUpUserSID(t, "1002"), service.onServedUserChange)
		if f.holds() {
			t.Fatal("the hold outlived the user's session")
		}
	})
	t.Run("the app is gone", func(t *testing.T) {
		f := useFakeReplaceFilters(t)
		shortenAppPipeCloseGrace(t, 20*time.Millisecond)
		servedUser := madeUpUserSID(t, "1001")
		access := servedAccess(t, servedUser)
		stopped := watchEngineStops(t)
		silenceAppPipeGrace(t, access)
		startSession(access, servedUser)
		client := startEventPipe(t, newServiceEventHub(), access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
		subscribeCounted(t, client, access, 1)
		askReplaceHold(t, 10)
		dropEventPipe(t, client)
		waitEngineStop(t, stopped)
		for deadline := time.Now().Add(5 * time.Second); f.holds(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the hold outlived the app")
			}
		}
	})
}
