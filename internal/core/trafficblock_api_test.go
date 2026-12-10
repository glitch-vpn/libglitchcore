package core

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestTrafficBlockRequestNeedsOn(t *testing.T) {
	for _, raw := range []string{`{}`, `{"localNetworks":true}`, `{"on":null}`} {
		var request trafficBlockRequest
		if err := json.Unmarshal([]byte(raw), &request); !errors.Is(err, errTrafficBlockNeedsOn) {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	var request trafficBlockRequest
	if err := json.Unmarshal([]byte(`{"on":false,"localNetworks":true}`), &request); err != nil || request.On || !request.LocalNetworks {
		t.Fatalf("off request = %+v, %v", request, err)
	}
	if !trafficBlockSupported {
		return
	}
	for _, raw := range []string{`{}`, `{"localNetworks":true}`, `{"on":null}`} {
		if got := SetTrafficBlock(raw); got != trafficBlockBadRequest {
			t.Fatalf("SetTrafficBlock(%s) = %d, want %d", raw, got, trafficBlockBadRequest)
		}
	}
}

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
	if got := trafficBlockResult(errTrafficBlockNotAutomatic); got != trafficBlockNotAutomatic {
		t.Fatalf("start type = %d", got)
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

func TestReplayDoesNotOvertakeANewerTrafficBlock(t *testing.T) {
	replaceController(t, &CoreController{})
	ctl := globalController.Load()
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	previousObserve := trafficBlockObserved
	trafficBlockObserved = nil
	t.Cleanup(func() {
		trafficBlockObserved = previousObserve
		ctl.trafficBlockJSON.Store(prev)
	})
	events := make(chan string, 4)
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			events <- message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	publishTrafficBlock(true, true, nil, true)
	select {
	case <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
	}

	release := make(chan struct{})
	started := make(chan struct{})
	go func() {
		trafficBlockMu.Lock()
		close(started)
		<-release
		ctl.trafficBlockJSON.Store(`{"on":false,"localNetworks":false}`)
		trafficBlockMu.Unlock()
	}()
	<-started
	done := make(chan struct{})
	go func() {
		ctl.replayTrafficBlock()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("replay emitted while a newer change held the block")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("replay did not finish")
	}
	var event trafficBlockEvent
	select {
	case msg := <-events:
		if err := json.Unmarshal([]byte(msg), &event); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("replay emitted nothing")
	}
	if event.On || event.LocalNetworks {
		t.Fatalf("replay = %+v", event)
	}
}
