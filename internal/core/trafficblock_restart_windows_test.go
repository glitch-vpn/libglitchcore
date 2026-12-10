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
	previousStart := serviceStartsAutomatically
	serviceStartsAutomatically = func() (bool, error) { return true, nil }
	t.Cleanup(func() { serviceStartsAutomatically = previousStart })
	previousRead := trafficBlockInstalled
	trafficBlockInstalled = func() (bool, bool, error) { return false, false, nil }
	t.Cleanup(func() { trafficBlockInstalled = previousRead })
	replaceController(t, &CoreController{})
	ctl := globalController.Load()
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	t.Cleanup(func() { ctl.trafficBlockJSON.Store(prev) })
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
	trafficBlockMu.Lock()
	leftOn := trafficBlock.on
	trafficBlockMu.Unlock()
	if leftOn {
		t.Fatal("a refused turn-on left the block marked on")
	}
}

func TestTurnOnWithoutASIDKeepsABlockThatIsAlreadyInstalled(t *testing.T) {
	if _, err := currentServiceSID(); !errors.Is(err, errTrafficBlockNeedsRestart) {
		t.Fatalf("sid lookup = %v; refusing to install a block from this process", err)
	}
	previousStart := serviceStartsAutomatically
	serviceStartsAutomatically = func() (bool, error) { return true, nil }
	t.Cleanup(func() { serviceStartsAutomatically = previousStart })
	previousRead := trafficBlockInstalled
	trafficBlockInstalled = func() (bool, bool, error) { return true, true, nil }
	t.Cleanup(func() { trafficBlockInstalled = previousRead })
	replaceController(t, &CoreController{})
	ctl := globalController.Load()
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
	trafficBlockMu.Lock()
	leftOn := trafficBlock.on
	trafficBlockMu.Unlock()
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

func TestTurnOnRefusesAServiceThatIsNotAutomatic(t *testing.T) {
	previousSID := currentServiceSID
	currentServiceSID = func() (string, error) { return "S-1-5-80-1-2-3-4-5", nil }
	previousStart := serviceStartsAutomatically
	serviceStartsAutomatically = func() (bool, error) { return false, nil }
	previousRead := trafficBlockInstalled
	trafficBlockInstalled = func() (bool, bool, error) { return false, false, nil }
	t.Cleanup(func() {
		currentServiceSID = previousSID
		serviceStartsAutomatically = previousStart
		trafficBlockInstalled = previousRead
	})
	replaceController(t, &CoreController{})
	ctl := globalController.Load()
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	t.Cleanup(func() { ctl.trafficBlockJSON.Store(prev) })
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
	var got string
	setStatusSink(func(code int32, message string) {
		if code == TrafficBlockEvent {
			got = message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })

	if code := ctl.applyTrafficBlock(trafficBlockRequest{On: true, LocalNetworks: true}); code != trafficBlockNotAutomatic {
		t.Fatalf("result = %d, want %d", code, trafficBlockNotAutomatic)
	}
	var event trafficBlockEvent
	if err := json.Unmarshal([]byte(got), &event); err != nil {
		t.Fatal(err)
	}
	if event.On || !event.LocalNetworks || event.Error != errTrafficBlockNotAutomatic.Error() {
		t.Fatalf("event = %+v", event)
	}
}

func TestRepairFailsWhileTheProviderRemains(t *testing.T) {
	previousDelete := deleteInstalledTrafficBlock
	previousPresent := trafficBlockProviderPresent
	deleteInstalledTrafficBlock = func() error { return nil }
	trafficBlockProviderPresent = func() (bool, error) { return true, nil }
	t.Cleanup(func() {
		deleteInstalledTrafficBlock = previousDelete
		trafficBlockProviderPresent = previousPresent
	})
	if err := repairTrafficBlock(); !errors.Is(err, errTrafficBlockProviderRemains) {
		t.Fatalf("repair = %v", err)
	}
}
