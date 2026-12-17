package core

import (
	"fmt"
	"log"
	"runtime"
	"runtime/metrics"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// goRuntimeMemBytes is the Go runtime's OS footprint (mapped, not yet released),
// isolated from the Flutter host sharing the process. Uses runtime/metrics to
// avoid ReadMemStats' stop-the-world; excludes C allocations. In the Windows
// service (no Flutter) it approximates process RSS - the iOS-NE budget proxy.
func goRuntimeMemBytes() uint64 {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() != metrics.KindUint64 || samples[1].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	total, released := samples[0].Value.Uint64(), samples[1].Value.Uint64()
	if released > total {
		return total
	}
	return total - released
}

// The whole stop-then-register transition is serialized: two concurrent
// callers (a replay racing a connect, or two service clients) would otherwise
// both pass the stop and orphan the first loop with an unreachable quit.
func (x *CoreController) startStats(interval time.Duration) {
	x.statsTransMu.Lock()
	defer x.statsTransMu.Unlock()
	x.stopStatsLocked()
	// Stats follow the session's process: local for an in-process (proxy-mode)
	// engine, the service's loop otherwise.
	if useServiceIPC && !x.anyLocalEngineRunning() {
		if err := serviceListenStats(interval); err != nil {
			logfmt.Warnf("[IPC] listen stats failed: %v", err)
		}
		return
	}
	// Local refs so the goroutine never reads fields after stopStats().
	quit := make(chan struct{})
	done := make(chan struct{})
	ticker := time.NewTicker(interval)
	x.statsMu.Lock()
	x.statsQuit = quit
	x.statsDone = done
	x.statsTicker = ticker
	x.statsMu.Unlock()
	log.Printf("[Generic] Started listenStats with interval %s", interval)
	go func(t *time.Ticker, q <-chan struct{}) {
		defer close(done)
		for {
			select {
			case <-t.C:
				x.statsMu.Lock()
				select {
				case <-q:
					x.statsMu.Unlock()
					log.Println("[Generic] stopStats triggered")
					return
				default:
				}
				session := x.current.Load()
				if session == nil {
					x.statsMu.Unlock()
					continue
				}
				rx, tx := session.run.traffic()
				durationMs := int64(0)
				connectedAt := session.connectedAtUnixMs.Load()
				if connectedAt > 0 {
					durationMs = time.Now().UnixMilli() - connectedAt
					if durationMs < 0 {
						durationMs = 0
					}
				}
				// Engine-process RSS (on Windows the service builds this event, so it's
				// the right process); the iOS-NE budget proxy.
				rss := currentProcessRSSBytes()
				goMem := goRuntimeMemBytes()
				link := ""
				if up, probeMs, known := session.livenessSnapshot(); known {
					link = fmt.Sprintf(",\"linkUp\":%t,\"probeMs\":%d", up, probeMs)
				}
				// Leak diagnostics for the slow "everything stops after hours" bug: a
				// rising goroutine or handle count over a long session flags a leak
				// (handles = sockets on Windows / fds on Linux). Log-only.
				logfmt.Debugf("[Generic] Stats: rx=%d, tx=%d, durationMs=%d, rss=%d, goMem=%d, goroutines=%d, handles=%d%s",
					rx, tx, durationMs, rss, goMem, runtime.NumGoroutine(), currentProcessHandleCount(), link)
				msg := fmt.Sprintf("{\"rx\":%d,\"tx\":%d,\"durationMs\":%d,\"rssBytes\":%d,\"goMemBytes\":%d%s}", rx, tx, durationMs, rss, goMem, link)
				x.emitStatus(StatsEvent, msg)
				x.statsMu.Unlock()
			case <-q:
				log.Println("[Generic] stopStats triggered")
				return
			}
		}
	}(ticker, quit)
}

func (x *CoreController) stopStats() {
	x.statsTransMu.Lock()
	defer x.statsTransMu.Unlock()
	x.stopStatsLocked()
}

func (x *CoreController) stopStatsLocked() {
	if useServiceIPC && !x.anyLocalEngineRunning() {
		if err := serviceStopStats(); err != nil {
			logfmt.Warnf("[IPC] stop stats failed: %v", err)
		}
		return
	}
	log.Println("[Generic] stopStats")
	x.statsMu.Lock()
	if x.statsQuit != nil {
		close(x.statsQuit)
		x.statsQuit = nil
	}
	if x.statsTicker != nil {
		x.statsTicker.Stop()
		x.statsTicker = nil
	}
	done := x.statsDone
	x.statsDone = nil
	x.statsMu.Unlock()
	if done != nil {
		<-done
	}
}
