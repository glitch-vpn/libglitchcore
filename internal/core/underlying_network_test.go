package core

import (
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

func TestNoteUnderlyingNetwork(t *testing.T) {
	resetCh, next := watchUnderlying(t, 2)

	NoteUnderlyingNetwork(UnderlyingTransportWifi, 42, UnderlyingNoticeChange, true)
	if got := next(); got != (capturedLog{LogEvent, "info", "liveness", "network beneath the tunnel: Wi-Fi"}) {
		t.Fatalf("transport line = %+v", got)
	}
	if got := next(); got != (capturedLog{LogEvent, "debug", "liveness", "network id 42"}) {
		t.Fatalf("id line = %+v", got)
	}
	waitReset(t, resetCh)

	NoteUnderlyingNetwork(UnderlyingTransportMobile, 7, UnderlyingNoticeChange, false)
	if got := next(); got.Message != "network beneath the tunnel: mobile data" || got.Level != "info" {
		t.Fatalf("mobile line = %+v", got)
	}
	if got := next(); got.Message != "network id 7" || got.Level != "debug" {
		t.Fatalf("mobile id = %+v", got)
	}
	assertNoReset(t, resetCh)

	NoteUnderlyingNetwork(UnderlyingTransportEthernet, 0, UnderlyingNoticeChange, false)
	if got := next(); got.Message != "network beneath the tunnel: Ethernet" {
		t.Fatalf("ethernet line = %+v", got)
	}
	assertNoReset(t, resetCh)

	NoteUnderlyingNetwork(UnderlyingTransportNone, 9, UnderlyingNoticeChange, false)
	if got := next(); got.Message != "network beneath the tunnel: none" || got.Level != "info" {
		t.Fatalf("none line = %+v", got)
	}
	if got := next(); got.Message != "network id 9" {
		t.Fatalf("none id = %+v", got)
	}

	NoteUnderlyingNetwork(UnderlyingTransportWifi, 11, UnderlyingNoticeDeferred, true)
	if got := next(); got != (capturedLog{LogEvent, "debug", "liveness", "deferred reset, network id 11"}) {
		t.Fatalf("deferred line = %+v", got)
	}
	assertNoReset(t, resetCh)

	NoteUnderlyingNetwork(0, 0, UnderlyingNoticeDeferred, true)
	if got := next(); got.Message != "deferred reset" || got.Level != "debug" {
		t.Fatalf("deferred without id = %+v", got)
	}

	NoteUnderlyingNetwork(UnderlyingTransportEthernet, 12, UnderlyingNoticeCancelled, true)
	if got := next(); got != (capturedLog{LogEvent, "debug", "liveness", "cancelled reset, network id 12"}) {
		t.Fatalf("cancelled line = %+v", got)
	}
	assertNoReset(t, resetCh)

	NoteUnderlyingNetwork(0, 0, UnderlyingNoticeCancelled, false)
	if got := next(); got.Message != "cancelled reset" {
		t.Fatalf("cancelled without id = %+v", got)
	}

	NoteUnderlyingNetwork(-1, 99, UnderlyingNoticeChange, true)
	if got := next(); got.Message != "network id 99" || got.Level != "debug" {
		t.Fatalf("unknown transport = %+v, want only the id", got)
	}
	waitReset(t, resetCh)

	NoteUnderlyingNetwork(UnderlyingTransportWifi, 1, 99, true)
	emitLog(logfmt.Info, "liveness", "marker")
	if got := next(); got.Message != "marker" {
		t.Fatalf("unknown notice = %+v, want the marker and no reset line", got)
	}
	assertNoReset(t, resetCh)
}

func TestNoteUnderlyingNetwork_LostNetworkDoesNotReset(t *testing.T) {
	resetCh, next := watchUnderlying(t, 2)
	NoteUnderlyingNetwork(UnderlyingTransportNone, 9, UnderlyingNoticeChange, true)
	if got := next(); got != (capturedLog{LogEvent, "info", "liveness", "network beneath the tunnel: none"}) {
		t.Fatalf("lost network line = %+v", got)
	}
	if got := next(); got != (capturedLog{LogEvent, "debug", "liveness", "network id 9"}) {
		t.Fatalf("lost network id = %+v", got)
	}
	assertNoReset(t, resetCh)
}

func TestNoteUnderlyingNetwork_InfoHidesTheDetail(t *testing.T) {
	resetCh, next := watchUnderlying(t, 1)
	NoteUnderlyingNetwork(UnderlyingTransportWifi, 42, UnderlyingNoticeChange, true)
	if got := next(); got.Message != "network beneath the tunnel: Wi-Fi" || got.Level != "info" {
		t.Fatalf("info line = %+v", got)
	}
	waitReset(t, resetCh)
	emitLog(logfmt.Info, "liveness", "marker")
	if got := next(); got.Message != "marker" {
		t.Fatalf("after the info line = %+v, want the marker with no debug id", got)
	}
}

func watchUnderlying(t *testing.T, verbosity int32) (<-chan struct{}, func() capturedLog) {
	t.Helper()
	logs := captureLogs(t, verbosity)
	resetCh := make(chan struct{}, 1)
	globalController.Load().standIn("xray", 0).livenessReset = resetCh
	seen := 0
	next := func() capturedLog {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			got := logs()
			if len(got) > seen {
				entry := got[seen]
				seen++
				return entry
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("log did not arrive, have %+v", logs())
		return capturedLog{}
	}
	return resetCh, next
}

func waitReset(t *testing.T, resetCh <-chan struct{}) {
	t.Helper()
	select {
	case <-resetCh:
	case <-time.After(2 * time.Second):
		t.Fatal("connection reset was not requested")
	}
}

func assertNoReset(t *testing.T, resetCh <-chan struct{}) {
	t.Helper()
	select {
	case <-resetCh:
		t.Fatal("connection reset was requested")
	default:
	}
}
