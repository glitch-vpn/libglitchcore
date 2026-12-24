//go:build !no_xray && !no_mihomo

package pinger

import (
	"fmt"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// What a ping of a thousand servers costs beside the same ping for the delay
// alone. Run it with
//
//	go test -tags with_gvisor -run '^$' -bench ThousandServers -benchtime 1x ./internal/pinger
//
// one case at a time, minutes apart on Windows: a case leaves some ten thousand
// loopback ports waiting, and the next one runs out of them.
//
// Half the servers are good at a round trip of 100 ms, a tenth at 300 ms, a
// quarter cut and the rest dead. The bytes are what crosses the servers'
// connections. The heap holds the servers and the network of the test too.
func BenchmarkThousandServers(b *testing.B) {
	page, _ := steadyPage(b)
	server := vlessServer(b, "", `{"network":"tcp"}`)
	dead := serve(b, func(net.Conn) {})
	for _, engine := range []string{"xray", "mihomo"} {
		for _, cut := range []int{0, 250} {
			for _, concurrency := range []int{64, 256} {
				for _, delayAlone := range []bool{true, false} {
					b.Run(fmt.Sprintf("%s/cut=%d/at once=%d/delay alone=%v", engine, cut, concurrency, delayAlone), func(b *testing.B) {
						good, far := &network{delay: 50 * time.Millisecond}, &network{delay: 150 * time.Millisecond}
						cutting := &network{delay: 50 * time.Millisecond, packets: 25}
						goodPort, farPort, cutPort := good.relay(b, server), far.relay(b, server), cutting.relay(b, server)
						links := make([]string, 1000)
						for i := range links {
							port := goodPort
							switch {
							case i%20 < 2:
								port = farPort
							case i%20 < 5:
								port = dead
							case i%20 < 10 && cut > 0:
								port = cutPort
							}
							links[i] = fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=none", testUser, port)
						}
						runtime.GC()
						var peak atomic.Uint64
						done := make(chan struct{})
						go func() {
							for {
								select {
								case <-done:
									return
								case <-time.After(100 * time.Millisecond):
									var stats runtime.MemStats
									runtime.ReadMemStats(&stats)
									peak.Store(max(peak.Load(), stats.HeapInuse+stats.StackInuse))
								}
							}
						}()
						b.ResetTimer()
						var alive, wronglyCut int
						for range b.N {
							alive, wronglyCut = 0, 0
							for _, result := range Measure(Request{Engine: engine, Links: links, ProbeURL: page, Concurrency: concurrency,
								ThroughTunnel: func() bool { return delayAlone }}) {
								switch {
								case result.Alive:
									alive++
								case result.Error == ErrCut.Error():
									if cut == 0 || result.Index%20 >= 10 || result.Index%20 < 5 {
										wronglyCut++
									}
								default:
									b.Log(result.Index%20, result.Error)
								}
							}
						}
						b.StopTimer()
						close(done)
						carried := good.up.Load() + good.down.Load() + far.up.Load() + far.down.Load() + cutting.up.Load() + cutting.down.Load()
						b.ReportMetric(float64(carried)/1e6, "MB")
						b.ReportMetric(float64(peak.Load())/(1<<20), "peak-MiB")
						b.ReportMetric(float64(alive), "alive")
						b.ReportMetric(float64(wronglyCut), "wrongly-cut")
						b.ReportMetric(b.Elapsed().Seconds(), "s")
					})
				}
			}
		}
	}
}
