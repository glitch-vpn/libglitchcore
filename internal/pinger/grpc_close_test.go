//go:build !no_xray

package pinger

import (
	"testing"
	"time"
)

// A gRPC probe dials a listener that accepts and drops. After the probe
// returns, nothing may dial it again: xray's client otherwise retries for ever.
func TestProbeStopsDialingAGRPCServer(t *testing.T) {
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
	if extra := dialsDuring(dials, 300*time.Millisecond, 2*time.Second); extra != 0 {
		t.Fatalf("dialed %d more times after the probe returned", extra)
	}
}

// A short probe of a server that accepts and holds returns while xray's
// retry loop is still dialing. Nothing may dial after the retry window.
func TestProbeStopsDialingAHeldGRPCServer(t *testing.T) {
	dials, _, port := acceptAndHold(t)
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
	// The janitor watches a closed probe for 3s (retrySweep). Count past that.
	if extra := dialsDuring(dials, 4*time.Second, 6*time.Second); extra != 0 {
		t.Fatalf("dialed %d more times after the retry window", extra)
	}
}

// Accept-and-drop fails each attempt quickly, so a 500 ms probe returns with
// retries still to run. Those must not continue past the retry window.
func TestProbeStopsDialingAGRPCServerBeforeTheRetryLoopEnds(t *testing.T) {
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
