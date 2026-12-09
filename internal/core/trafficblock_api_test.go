package core

import "testing"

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
