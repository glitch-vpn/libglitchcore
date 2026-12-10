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
	commitTrafficBlock = func(on, local bool) error {
		got = trafficBlockRequest{On: on, LocalNetworks: local}
		publishTrafficBlock(on, local, nil, true)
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

	commitTrafficBlock = func(bool, bool) error { return errors.New("bfe down") }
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

	commitTrafficBlock = func(bool, bool) error { return errTrafficBlockNeedsRestart }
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
