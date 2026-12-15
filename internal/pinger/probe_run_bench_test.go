//go:build !no_xray

package pinger

import (
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

// A ping run over thousands of gRPC servers that accept and hold leaves no
// client open once it is over. Run it with
//
//	go test -tags with_gvisor -run '^$' -bench ProbeRun -benchtime 1x ./internal/pinger
//
// It reports the run's time, the most goroutines it held, and the clients,
// map entries and connections still there twenty seconds after it, which is
// longer than the sweep keeps a closed instance in view.
func BenchmarkProbeRunLeavesNoGRPCClients(b *testing.B) {
	const (
		probes      = 4000
		concurrency = 256
		rest        = 20 * time.Second
	)
	for range b.N {
		var dials, closed []*atomic.Int32
		var links []string
		var ports []int
		for range 4 {
			d, c, port := acceptAndHold(b)
			dials, closed, ports = append(dials, d), append(closed, c), append(ports, port)
		}
		for i := range probes {
			links = append(links, grpcLink(ports[i%len(ports)]))
		}

		var peak atomic.Int64
		stopSampling := make(chan struct{})
		go func() {
			for {
				select {
				case <-stopSampling:
					return
				case <-time.After(20 * time.Millisecond):
					if n := int64(runtime.NumGoroutine()); n > peak.Load() {
						peak.Store(n)
					}
				}
			}
		}()
		start := time.Now()
		results := Measure(Request{Engine: "xray", Links: links, ProbeURL: "http://127.0.0.1:1/", TimeoutMs: 1000, Concurrency: concurrency})
		elapsed := time.Since(start)
		if len(results) != probes {
			b.Fatalf("%d results for %d probes", len(results), probes)
		}
		time.Sleep(rest)
		close(stopSampling)

		var open int32
		for i := range dials {
			open += dials[i].Load() - closed[i].Load()
		}
		clients := grpcClientGoroutines()
		pinned := xraydialer.PinnedClients()
		b.ReportMetric(elapsed.Seconds(), "run-s")
		b.ReportMetric(float64(peak.Load()), "peak-goroutines")
		b.ReportMetric(float64(clients), "clients-left")
		b.ReportMetric(float64(pinned), "map-entries-left")
		b.ReportMetric(float64(open), "connections-left")
		b.Logf("run %.2fs, peak goroutines %d, %d gRPC clients, %d map entries and %d connections left %v after", elapsed.Seconds(), peak.Load(), clients, pinned, open, rest)
		if clients != 0 || pinned != 0 || open != 0 {
			b.Fatal("a gRPC client, a map entry or a connection outlived the run")
		}
	}
}

func grpcClientGoroutines() int {
	buf := make([]byte, 128<<20)
	n := runtime.Stack(buf, true)
	count := 0
	for _, g := range strings.Split(string(buf[:n]), "\n\n") {
		if strings.Contains(g, "google.golang.org/grpc.(*addrConn)") {
			count++
		}
	}
	return count
}
