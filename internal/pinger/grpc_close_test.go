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
