//go:build !no_xray

package pinger

import (
	"testing"
	"time"
)

// The test windows count from the probe's return. xray's retry loop, which
// no context stops, runs on after it; the core closes each client the loop
// opens within one sweep tick, and the loop ends within retryLoopBound
// (internal/xraydialer) of the close.
const retryLoopEnd = 8 * time.Second

// A gRPC probe dials a listener that accepts and drops. After the probe
// returns, nothing may dial it again: xray's client otherwise retries for ever.
func TestProbeStopsDialingAGRPCServer(t *testing.T) {
	t.Parallel()
	dials, port := acceptAndDrop(t)
	results := Measure(Request{
		Engine:    "xray",
		Links:     []string{grpcLink(port)},
		ProbeURL:  "http://127.0.0.1:1/",
		TimeoutMs: 2000,
	})
	if len(results) != 1 || results[0].Engine != "xray" {
		t.Fatalf("probe = %+v", results)
	}
	if dials.Load() == 0 {
		t.Fatal("the probe never dialed")
	}
	if extra := dialsDuring(dials, 4*time.Second, 4*time.Second); extra != 0 {
		t.Fatalf("dialed %d more times after the retry window", extra)
	}
}

// A short probe of a server that accepts and holds returns while xray's
// retry loop is still dialing. Every client it opens is closed, and nothing
// dials after the loop ends.
func TestProbeStopsDialingAHeldGRPCServer(t *testing.T) {
	t.Parallel()
	dials, closed, port := acceptAndHold(t)
	results := Measure(Request{
		Engine:    "xray",
		Links:     []string{grpcLink(port)},
		ProbeURL:  "http://127.0.0.1:1/",
		TimeoutMs: 1000,
	})
	if len(results) != 1 || results[0].Engine != "xray" {
		t.Fatalf("probe = %+v", results)
	}
	if dials.Load() == 0 {
		t.Fatal("the probe never dialed")
	}
	time.Sleep(retryLoopEnd)
	if open := dials.Load() - closed.Load(); open != 0 {
		t.Fatalf("%d connections to the server still open after the retry window", open)
	}
	if extra := dialsDuring(dials, 0, 3*time.Second); extra != 0 {
		t.Fatalf("dialed %d more times after the retry window", extra)
	}
}

// Accept-and-drop fails each attempt quickly, so a 500 ms probe returns with
// retries still to run. Those must not continue past the retry window.
func TestProbeStopsDialingAGRPCServerBeforeTheRetryLoopEnds(t *testing.T) {
	t.Parallel()
	dials, port := acceptAndDrop(t)
	results := Measure(Request{
		Engine:    "xray",
		Links:     []string{grpcLink(port)},
		ProbeURL:  "http://127.0.0.1:1/",
		TimeoutMs: 500,
	})
	if len(results) != 1 || results[0].Engine != "xray" {
		t.Fatalf("probe = %+v", results)
	}
	if dials.Load() == 0 {
		t.Fatal("the probe never dialed")
	}
	if extra := dialsDuring(dials, 4*time.Second, 4*time.Second); extra != 0 {
		t.Fatalf("dialed %d more times after the retry window", extra)
	}
}
