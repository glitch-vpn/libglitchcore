//go:build !no_mihomo

package pinger

import (
	"testing"
	"time"
)

// Mihomo's gRPC transport dials per attempt. A probe that has returned
// leaves no client retrying the server.
func TestMihomoProbeStopsDialingAGRPCServer(t *testing.T) {
	t.Parallel()
	dials, port := acceptAndDrop(t)
	results := Measure(Request{
		Engine:    "mihomo",
		Links:     []string{grpcLink(port)},
		ProbeURL:  "http://127.0.0.1:1/",
		TimeoutMs: 2000,
	})
	if len(results) != 1 || results[0].Engine != "mihomo" {
		t.Fatalf("probe = %+v", results)
	}
	if dials.Load() == 0 {
		t.Fatal("the probe never dialed")
	}
	if extra := dialsDuring(dials, 300*time.Millisecond, 2*time.Second); extra != 0 {
		t.Fatalf("dialed %d more times after the probe returned", extra)
	}
}
