package core

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestSetTrafficBlockRefusesWithoutTheService(t *testing.T) {
	if !trafficBlockSupported {
		if got := SetTrafficBlock(`{"on":true,"localNetworks":true}`); got != trafficBlockUnsupported {
			t.Fatalf("SetTrafficBlock() = %d, want %d", got, trafficBlockUnsupported)
		}
		return
	}
	if buildModeService {
		t.Skip("the service build applies the block itself")
	}
	previous := useServiceIPC
	useServiceIPC = false
	t.Cleanup(func() { useServiceIPC = previous })
	if got := SetTrafficBlock(`{`); got != trafficBlockBadRequest {
		t.Fatalf("malformed SetTrafficBlock() = %d, want %d", got, trafficBlockBadRequest)
	}
	if got := SetTrafficBlock(`{"on":true}`); got != trafficBlockNoService {
		t.Fatalf("SetTrafficBlock() = %d, want %d", got, trafficBlockNoService)
	}
}

func TestTrafficBlockReplaySurvivesASessionClear(t *testing.T) {
	x := &CoreController{}
	const payload = `{"on":true,"localNetworks":true}`
	x.trafficBlockJSON.Store(payload)
	x.clearSessionState()
	if got, _ := x.trafficBlockJSON.Load().(string); got != payload {
		t.Fatalf("session clear left %q", got)
	}
	var got string
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			got = message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	previous := useServiceIPC
	useServiceIPC = false
	t.Cleanup(func() { useServiceIPC = previous })
	x.replaySession()
	if got != payload {
		t.Fatalf("replay = %q", got)
	}
}

func TestTrafficBlockResultNamesARestart(t *testing.T) {
	if got := trafficBlockResult(nil); got != ResultSuccess {
		t.Fatalf("success = %d", got)
	}
	if got := trafficBlockResult(errTrafficBlockNeedsRestart); got != trafficBlockNeedsRestart {
		t.Fatalf("restart = %d", got)
	}
	if got := trafficBlockResult(errors.New("bfe down")); got != ResultError {
		t.Fatalf("other = %d", got)
	}
}

func TestTrafficBlockEventRepeatsAnIdenticalChange(t *testing.T) {
	replaceController(t, &CoreController{})
	ctl := globalController.Load()
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	t.Cleanup(func() { ctl.trafficBlockJSON.Store(prev) })
	var n int
	var last string
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			n++
			last = message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	publishTrafficBlock(true, true, nil, true)
	publishTrafficBlock(true, true, nil, true)
	publishTrafficBlock(true, true, nil, false)
	if n != 2 {
		t.Fatalf("events = %d", n)
	}
	var event trafficBlockEvent
	if err := json.Unmarshal([]byte(last), &event); err != nil {
		t.Fatal(err)
	}
	if !event.On || !event.LocalNetworks || event.Error != "" {
		t.Fatalf("event = %+v", event)
	}
}
