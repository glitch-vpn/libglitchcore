//go:build service && windows

package core

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestServiceDispatchSetTrafficBlock(t *testing.T) {
	Initialize()
	var got trafficBlockRequest
	previous := commitTrafficBlock
	commitTrafficBlock = func(req trafficBlockRequest) error {
		got = req
		publishTrafficBlock(req.On, req.LocalNetworks, nil, true)
		return nil
	}
	t.Cleanup(func() { commitTrafficBlock = previous })

	events := make(chan string, 1)
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			select {
			case events <- message:
			default:
			}
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })

	resp := dispatchCommand(pipeCommand{
		Action:  "set_traffic_block",
		Payload: json.RawMessage(`{"request":"{\"on\":true,\"localNetworks\":true}"}`),
	})
	if !resp.OK {
		t.Fatalf("set_traffic_block: %s", resp.Error)
	}
	if !got.On || !got.LocalNetworks {
		t.Fatalf("applied %+v", got)
	}
	select {
	case msg := <-events:
		var event trafficBlockEvent
		if err := json.Unmarshal([]byte(msg), &event); err != nil {
			t.Fatal(err)
		}
		if !event.On || !event.LocalNetworks || event.Error != "" {
			t.Fatalf("event = %+v", event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no traffic block event")
	}

	commitTrafficBlock = func(trafficBlockRequest) error { return errors.New("bfe down") }
	failed := dispatchCommand(pipeCommand{
		Action:  "set_traffic_block",
		Payload: json.RawMessage(`{"request":"{\"on\":false}"}`),
	})
	if !failed.OK {
		t.Fatalf("a failed change was a transport error: %s", failed.Error)
	}
	data, _ := failed.Data.(map[string]int32)
	if data["result"] != ResultError {
		t.Fatalf("result = %v", failed.Data)
	}

	commitTrafficBlock = func(trafficBlockRequest) error { return errTrafficBlockNeedsRestart }
	restart := dispatchCommand(pipeCommand{
		Action:  "set_traffic_block",
		Payload: json.RawMessage(`{"request":"{\"on\":true}"}`),
	})
	if !restart.OK {
		t.Fatalf("a restart refusal was a transport error: %s", restart.Error)
	}
	restarted, _ := restart.Data.(map[string]int32)
	if restarted["result"] != trafficBlockNeedsRestart {
		t.Fatalf("result = %v", restart.Data)
	}

	called := false
	commitTrafficBlock = func(trafficBlockRequest) error {
		called = true
		return nil
	}
	missing := dispatchCommand(pipeCommand{
		Action:  "set_traffic_block",
		Payload: json.RawMessage(`{"request":"{\"localNetworks\":true}"}`),
	})
	if !missing.OK {
		t.Fatalf("a request without on was a transport error: %s", missing.Error)
	}
	data, _ = missing.Data.(map[string]int32)
	if data["result"] != trafficBlockBadRequest || called {
		t.Fatalf("result = %v, commit called = %t", missing.Data, called)
	}

	called = false
	window := dispatchCommand(pipeCommand{
		Action:  "set_traffic_block",
		Payload: json.RawMessage(`{"request":"{\"on\":true,\"keepWithinSeconds\":0}"}`),
	})
	if !window.OK {
		t.Fatalf("a bad keep window was a transport error: %s", window.Error)
	}
	data, _ = window.Data.(map[string]int32)
	if data["result"] != trafficBlockBadRequest || called {
		t.Fatalf("keep window = %v, commit called = %t", window.Data, called)
	}
}

func TestSyncTrafficBlockClearsWhatRepairLeftCached(t *testing.T) {
	Initialize()
	ctl := globalController.Load()
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	t.Cleanup(func() { ctl.trafficBlockJSON.Store(prev) })
	previous := performTrafficBlockSync
	performTrafficBlockSync = func() error {
		publishTrafficBlock(false, false, nil, true)
		return nil
	}
	t.Cleanup(func() { performTrafficBlockSync = previous })

	var events []string
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			events = append(events, message)
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })

	publishTrafficBlock(true, true, nil, true)
	resp := dispatchCommand(pipeCommand{Action: "sync_traffic_block"})
	if !resp.OK {
		t.Fatalf("sync: %s", resp.Error)
	}
	ctl.replayTrafficBlock()
	if len(events) != 3 {
		t.Fatalf("events = %d (%q)", len(events), events)
	}
	var replayed trafficBlockEvent
	if err := json.Unmarshal([]byte(events[2]), &replayed); err != nil {
		t.Fatal(err)
	}
	if replayed.On || replayed.LocalNetworks || replayed.Error != "" {
		t.Fatalf("replay after repair = %+v", replayed)
	}
}

func TestNotKeptReplayReadsTheFilters(t *testing.T) {
	Initialize()
	ctl := globalController.Load()
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	previousObserve := trafficBlockObserved
	previousStored := trafficBlockStored
	trafficBlockMu.Lock()
	held := trafficBlock
	trafficBlockMu.Unlock()
	t.Cleanup(func() {
		trafficBlockObserved = previousObserve
		trafficBlockStored = previousStored
		ctl.trafficBlockJSON.Store(prev)
		trafficBlockMu.Lock()
		trafficBlock = held
		trafficBlockMu.Unlock()
	})
	trafficBlockMu.Lock()
	trafficBlock = trafficBlockHold{}
	trafficBlockMu.Unlock()
	trafficBlockObserved = func() (bool, bool, error) { return false, true, nil }
	trafficBlockStored = func() (trafficBlockRecord, error) {
		return trafficBlockRecord{Present: true, Choice: true, Local: false, NotKept: true}, nil
	}
	var got string
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			got = message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	trafficBlockMu.Lock()
	replayTrafficBlockFromObservation()
	trafficBlockMu.Unlock()
	var event trafficBlockEvent
	if err := json.Unmarshal([]byte(got), &event); err != nil {
		t.Fatal(err)
	}
	if event.On || !event.LocalNetworks || !event.NotKept || event.Error != "" {
		t.Fatalf("replay = %+v", event)
	}
}

func TestReplayReadsTheBlockThatIsInstalled(t *testing.T) {
	Initialize()
	ctl := globalController.Load()
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	previous := trafficBlockObserved
	trafficBlockObserved = func() (bool, bool, error) { return false, true, nil }
	t.Cleanup(func() {
		trafficBlockObserved = previous
		ctl.trafficBlockJSON.Store(prev)
	})
	trafficBlockMu.Lock()
	known, on, local, spec := trafficBlock.known, trafficBlock.on, trafficBlock.local, trafficBlock.spec
	trafficBlockMu.Unlock()
	t.Cleanup(func() {
		trafficBlockMu.Lock()
		trafficBlock.known = known
		trafficBlock.on = on
		trafficBlock.local = local
		trafficBlock.spec = spec
		trafficBlockMu.Unlock()
	})
	publishTrafficBlock(true, true, nil, true)
	var got string
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			got = message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	ctl.replayTrafficBlock()
	var event trafficBlockEvent
	if err := json.Unmarshal([]byte(got), &event); err != nil {
		t.Fatal(err)
	}
	if event.On || !event.LocalNetworks || event.Error != "" {
		t.Fatalf("replay = %+v", event)
	}
	trafficBlockMu.Lock()
	leftOn := trafficBlock.on
	trafficBlockMu.Unlock()
	if leftOn {
		t.Fatal("a block WFP does not have stayed marked on")
	}
}
