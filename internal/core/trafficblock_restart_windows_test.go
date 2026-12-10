//go:build windows

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestTurnOnWithoutAServiceSIDReportsOff(t *testing.T) {
	if _, err := currentServiceSID(); !errors.Is(err, errTrafficBlockNeedsRestart) {
		t.Fatalf("sid lookup = %v; refusing to install a block from this process", err)
	}
	previousRead := trafficBlockInstalled
	trafficBlockInstalled = func() (bool, bool, error) { return false, false, nil }
	t.Cleanup(func() { trafficBlockInstalled = previousRead })
	replaceController(t, &CoreController{})
	ctl := globalController.Load()
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	t.Cleanup(func() { ctl.trafficBlockJSON.Store(prev) })
	trafficBlock.mu.Lock()
	known, on, local, spec := trafficBlock.known, trafficBlock.on, trafficBlock.local, trafficBlock.spec
	trafficBlock.mu.Unlock()
	t.Cleanup(func() {
		trafficBlock.mu.Lock()
		trafficBlock.known = known
		trafficBlock.on = on
		trafficBlock.local = local
		trafficBlock.spec = spec
		trafficBlock.mu.Unlock()
	})

	var got string
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			got = message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })

	if code := ctl.applyTrafficBlock(trafficBlockRequest{On: true, LocalNetworks: true}); code != trafficBlockNeedsRestart {
		t.Fatalf("result = %d, want %d", code, trafficBlockNeedsRestart)
	}
	var event trafficBlockEvent
	if err := json.Unmarshal([]byte(got), &event); err != nil {
		t.Fatal(err)
	}
	if event.On || !event.LocalNetworks || event.Error != errTrafficBlockNeedsRestart.Error() {
		t.Fatalf("event = %+v", event)
	}
	trafficBlock.mu.Lock()
	leftOn := trafficBlock.on
	trafficBlock.mu.Unlock()
	if leftOn {
		t.Fatal("a refused turn-on left the block marked on")
	}
}

func TestTurnOnWithoutASIDKeepsABlockThatIsAlreadyInstalled(t *testing.T) {
	if _, err := currentServiceSID(); !errors.Is(err, errTrafficBlockNeedsRestart) {
		t.Fatalf("sid lookup = %v; refusing to install a block from this process", err)
	}
	previousRead := trafficBlockInstalled
	trafficBlockInstalled = func() (bool, bool, error) { return true, true, nil }
	t.Cleanup(func() { trafficBlockInstalled = previousRead })
	replaceController(t, &CoreController{})
	ctl := globalController.Load()
	trafficBlock.mu.Lock()
	known, on, local, spec := trafficBlock.known, trafficBlock.on, trafficBlock.local, trafficBlock.spec
	trafficBlock.mu.Unlock()
	t.Cleanup(func() {
		trafficBlock.mu.Lock()
		trafficBlock.known = known
		trafficBlock.on = on
		trafficBlock.local = local
		trafficBlock.spec = spec
		trafficBlock.mu.Unlock()
	})
	var got string
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			got = message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })

	if code := ctl.applyTrafficBlock(trafficBlockRequest{On: true, LocalNetworks: false}); code != trafficBlockNeedsRestart {
		t.Fatalf("result = %d, want %d", code, trafficBlockNeedsRestart)
	}
	var event trafficBlockEvent
	if err := json.Unmarshal([]byte(got), &event); err != nil {
		t.Fatal(err)
	}
	if !event.On || !event.LocalNetworks || event.Error != errTrafficBlockNeedsRestart.Error() {
		t.Fatalf("event = %+v", event)
	}
	trafficBlock.mu.Lock()
	leftOn := trafficBlock.on
	trafficBlock.mu.Unlock()
	if !leftOn {
		t.Fatal("a block that is installed was marked off")
	}
}

func TestRepairIgnoresAServiceThatIsNotRunning(t *testing.T) {
	if err := trafficBlockRepairNotify(nil); err != nil {
		t.Fatal(err)
	}
	if err := trafficBlockRepairNotify(fmt.Errorf("dial command pipe: %w", errServiceNotRunning)); err != nil {
		t.Fatal(err)
	}
	if err := trafficBlockRepairNotify(fmt.Errorf("dial command pipe: %w", errServicePipesNotPublished)); err != nil {
		t.Fatal(err)
	}
	if err := trafficBlockRepairNotify(errors.New("the service did not re-sync")); err == nil {
		t.Fatal("a failed re-sync was success")
	}
}
