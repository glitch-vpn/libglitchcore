package core

import (
	"slices"
	"sync"
	"sync/atomic"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

var statusSink atomic.Value

func init() {
	statusSink.Store((func(int32, string))(nil))
}

// setStatusSink registers the one callback every event reaches. It must
// return promptly and never block: events deferred during an FFI call, and
// every event behind them, wait for it on one goroutine, and once
// maxDeferredStatus are waiting the oldest log and connection events go.
func setStatusSink(fn func(int32, string)) {
	if fn == nil {
		statusSink.Store((func(int32, string))(nil))
		statusCallbackRegistered.Store(false)
		return
	}
	statusSink.Store(fn)
	statusCallbackRegistered.Store(true)
}

// registeredSink is the callback events go to now, nil for none.
func registeredSink() func(int32, string) {
	if !statusCallbackRegistered.Load() {
		return nil
	}
	callback, _ := statusSink.Load().(func(int32, string))
	return callback
}

// deferredStatus delivers the events emitted while an FFI export runs, on its
// own goroutine and in the order they were emitted. While it holds any, later
// events queue behind them, so one sent after the export returns cannot
// overtake one sent during it.
var deferredStatus statusQueue

// maxDeferredStatus is where the queue begins to shed. Events that may not be
// shed can pass it.
const maxDeferredStatus = 2048

type statusEvent struct {
	callback func(int32, string)
	code     int32
	message  string
	// recording is a connection's, 0 for any other event.
	recording uint64
}

type statusQueue struct {
	mu       sync.Mutex
	pending  []statusEvent
	draining bool
	// dropped counts the traffic events shed since the queue was last empty.
	dropped int
}

// offer queues ev when it must not run on the caller's goroutine or when
// events are already queued; false means the caller delivers it now.
func (q *statusQueue) offer(ev statusEvent, mustDefer bool) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !mustDefer && !q.draining {
		return false
	}
	if len(q.pending) >= maxDeferredStatus {
		q.dropOldestDroppable()
	}
	q.pending = append(q.pending, ev)
	if !q.draining {
		q.draining = true
		go q.drain()
	}
	return true
}

// Only traffic events below the error level are shed; lifecycle, stats,
// server and error events stay, and there are few enough of those to keep
// every one.
func (q *statusQueue) dropOldestDroppable() {
	for i, ev := range q.pending {
		if describesTraffic(ev.code) && ev.code != LogError {
			// The few before it move, not the many behind it.
			copy(q.pending[1:i+1], q.pending[:i])
			q.pending[0] = statusEvent{}
			q.pending = q.pending[1:]
			q.dropped++
			return
		}
	}
}

// describesTraffic is true of log and connection events: they name what the
// tunnel carries.
func describesTraffic(code int32) bool {
	return code == LogEvent || code == LogError || code == ConnEvent
}

// dropTrafficEvents discards the queued traffic events, which belong to
// whoever was served when they were emitted.
func (q *statusQueue) dropTrafficEvents() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pending = slices.DeleteFunc(q.pending, func(ev statusEvent) bool { return describesTraffic(ev.code) })
}

func (q *statusQueue) drain() {
	for {
		q.mu.Lock()
		if len(q.pending) == 0 {
			q.pending = nil
			q.draining = false
			dropped := q.dropped
			q.dropped = 0
			q.mu.Unlock()
			if dropped > 0 {
				logfmt.Warnf("[core] %d log and connection events dropped: the listener fell behind", dropped)
			}
			return
		}
		ev := q.pending[0]
		q.pending[0] = statusEvent{}
		q.pending = q.pending[1:]
		q.mu.Unlock()
		if ev.recording == 0 || ev.recording == connInspectEnabled.recording() {
			ev.callback(ev.code, ev.message)
		}
	}
}
