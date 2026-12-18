package core

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
)

func TestLiveness_ServerResetSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSession()
		link := &fakeTunnel{}
		link.cut.Store(true)
		timings := defaultLivenessTimings()
		timings.idle = 17 * time.Second
		var resetsMu sync.Mutex
		var resetTimes []time.Time
		waitForResets := func() []time.Time {
			synctest.Wait()
			resetsMu.Lock()
			defer resetsMu.Unlock()
			return slices.Clone(resetTimes)
		}
		s.startLiveness(livenessParams{timings: timings, probe: link.probe, traffic: link.traffic, reset: func() {
			if !linkIs(s, liveness.StateDown) {
				t.Error("automatic reset ran before the link read down")
			}
			resetsMu.Lock()
			resetTimes = append(resetTimes, time.Now())
			resetsMu.Unlock()
		}})
		defer s.stopLiveness()

		time.Sleep(timings.stall + timings.probeTimeout - time.Millisecond)
		resets := waitForResets()
		if len(resets) != 0 {
			t.Fatalf("reset before the failed probe round finished: %v", resets)
		}
		time.Sleep(time.Millisecond)
		resets = waitForResets()
		if len(resets) != 1 || !resets[0].Equal(time.Now()) {
			t.Fatalf("first reset = %v, want one immediately when link reads down", resets)
		}
		first := resets[0]
		for i, wait := range []time.Duration{10 * time.Second, 30 * time.Second, 60 * time.Second, timings.idle, timings.idle} {
			time.Sleep(wait - time.Millisecond)
			resets = waitForResets()
			if len(resets) != i+1 {
				t.Fatalf("before retry %d: got %d resets", i+1, len(resets))
			}
			time.Sleep(time.Millisecond)
			resets = waitForResets()
			if len(resets) != i+2 || !resets[i+1].Equal(time.Now()) {
				t.Fatalf("retry %d did not reset after %s: %v", i+1, wait, resets)
			}
		}
		starts := link.startOffsets(first)
		for _, at := range resets {
			if !slices.Contains(starts, at.Sub(first)) {
				t.Fatalf("reset at %s did not probe immediately, starts = %v", at.Sub(first), starts)
			}
		}

		link.cut.Store(false)
		link.rx.Add(1)
		waitState(t, s, liveness.StateUp, 2*time.Second)
		time.Sleep(downResetHold)
		resets = waitForResets()
		if len(resets) != 6 {
			t.Fatalf("retry after recovery: %v", resets)
		}

		link.cut.Store(true)
		link.tx.Add(1)
		waitState(t, s, liveness.StateDown, 30*time.Second)
		resets = waitForResets()
		if len(resets) != 7 {
			t.Fatalf("second outage did not reset immediately: %v", resets)
		}
		time.Sleep(time.Until(resets[6].Add(10 * time.Second)))
		resets = waitForResets()
		if len(resets) != 8 || resets[7].Sub(resets[6]) != 10*time.Second {
			t.Fatalf("second outage did not restart the schedule: %v", resets)
		}
	})
}

func TestLiveness_BriefRecoveryKeepsResetSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSession()
		link := &fakeTunnel{}
		link.cut.Store(true)
		timings := defaultLivenessTimings()
		timings.probeTimeout = 50 * time.Millisecond
		timings.stall = 50 * time.Millisecond
		timings.quick = 50 * time.Millisecond
		timings.silence = 50 * time.Millisecond
		timings.idle = time.Hour
		var resetsMu sync.Mutex
		var resetTimes []time.Time
		waitForResets := func() []time.Time {
			synctest.Wait()
			resetsMu.Lock()
			defer resetsMu.Unlock()
			return slices.Clone(resetTimes)
		}
		s.startLiveness(livenessParams{timings: timings, probe: link.probe, traffic: link.traffic, reset: func() {
			resetsMu.Lock()
			resetTimes = append(resetTimes, time.Now())
			resetsMu.Unlock()
		}})
		defer s.stopLiveness()

		time.Sleep(timings.stall + timings.probeTimeout)
		resets := waitForResets()
		if len(resets) != 1 {
			t.Fatalf("first reset: %v", resets)
		}
		first := resets[0]

		link.cut.Store(false)
		link.rx.Add(1)
		waitState(t, s, liveness.StateUp, 2*time.Second)
		time.Sleep(time.Second)
		if resets = waitForResets(); len(resets) != 1 {
			t.Fatalf("resets while up: %v", resets)
		}

		link.cut.Store(true)
		link.tx.Add(1)
		waitState(t, s, liveness.StateDown, 30*time.Second)
		if resets = waitForResets(); len(resets) != 1 {
			t.Fatalf("fall back to down reset early: %v", resets)
		}
		time.Sleep(time.Until(first.Add(10*time.Second)) - time.Millisecond)
		if resets = waitForResets(); len(resets) != 1 {
			t.Fatalf("reset before the continued 10s wait: %v", resets)
		}
		time.Sleep(time.Millisecond)
		resets = waitForResets()
		if len(resets) != 2 || !resets[1].Equal(first.Add(10*time.Second)) {
			t.Fatalf("schedule did not continue at 10s: %v", resets)
		}
		time.Sleep(time.Until(resets[1].Add(30*time.Second)) - time.Millisecond)
		if resets = waitForResets(); len(resets) != 2 {
			t.Fatalf("reset before the continued 30s wait: %v", resets)
		}
		time.Sleep(time.Millisecond)
		resets = waitForResets()
		if len(resets) != 3 || resets[2].Sub(resets[1]) != 30*time.Second {
			t.Fatalf("schedule did not continue at 30s: %v", resets)
		}
	})
}

func TestLiveness_SustainedRecoveryClearsResetSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSession()
		link := &fakeTunnel{}
		link.cut.Store(true)
		timings := defaultLivenessTimings()
		timings.probeTimeout = 50 * time.Millisecond
		timings.stall = 50 * time.Millisecond
		timings.quick = 50 * time.Millisecond
		timings.silence = 50 * time.Millisecond
		timings.idle = time.Hour
		var resetsMu sync.Mutex
		var resetTimes []time.Time
		waitForResets := func() []time.Time {
			synctest.Wait()
			resetsMu.Lock()
			defer resetsMu.Unlock()
			return slices.Clone(resetTimes)
		}
		s.startLiveness(livenessParams{timings: timings, probe: link.probe, traffic: link.traffic, reset: func() {
			resetsMu.Lock()
			resetTimes = append(resetTimes, time.Now())
			resetsMu.Unlock()
		}})
		defer s.stopLiveness()

		time.Sleep(timings.stall + timings.probeTimeout)
		resets := waitForResets()
		if len(resets) != 1 {
			t.Fatalf("first reset: %v", resets)
		}

		link.cut.Store(false)
		link.rx.Add(1)
		waitState(t, s, liveness.StateUp, 2*time.Second)
		time.Sleep(downResetHold)
		if resets = waitForResets(); len(resets) != 1 {
			t.Fatalf("resets during a sustained recovery: %v", resets)
		}

		link.cut.Store(true)
		link.tx.Add(1)
		waitState(t, s, liveness.StateDown, 30*time.Second)
		resets = waitForResets()
		if len(resets) != 2 {
			t.Fatalf("sustained recovery did not start a new schedule: %v", resets)
		}
		time.Sleep(time.Until(resets[1].Add(10*time.Second)) - time.Millisecond)
		if resets = waitForResets(); len(resets) != 2 {
			t.Fatalf("new schedule reset before 10s: %v", resets)
		}
		time.Sleep(time.Millisecond)
		resets = waitForResets()
		if len(resets) != 3 || resets[2].Sub(resets[1]) != 10*time.Second {
			t.Fatalf("new schedule did not reset at 10s: %v", resets)
		}
	})
}

func TestLiveness_RequestedResetReplacesInFlightProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSession()
		link := &fakeTunnel{latency: time.Second}
		started := time.Now()
		var resets atomic.Int32
		s.startLiveness(livenessParams{probe: link.probe, reset: func() { resets.Add(1) }})
		defer s.stopLiveness()

		time.Sleep(500 * time.Millisecond)
		s.x.requestServerConnectionReset()
		synctest.Wait()
		if starts, count := link.startOffsets(started), resets.Load(); count != 1 || !slices.Equal(starts, []time.Duration{0, 500 * time.Millisecond}) {
			t.Fatalf("in-flight probe: resets = %d, probe starts = %v", count, starts)
		}
		if got := link.inFlight.Load(); got != 1 {
			t.Fatalf("%d probes in flight after reset, want one", got)
		}

		time.Sleep(time.Second)
		synctest.Wait()
		if !linkIs(s, liveness.StateUp) {
			t.Fatal("link did not read up after the replacement probe answered")
		}
		s.x.requestServerConnectionReset()
		synctest.Wait()
		if starts, count := link.startOffsets(started), resets.Load(); count != 2 || !slices.Equal(starts, []time.Duration{0, 500 * time.Millisecond, 1500 * time.Millisecond}) {
			t.Fatalf("idle link: resets = %d, probe starts = %v", count, starts)
		}
		s.stopLiveness()
		if got := link.inFlight.Load(); got != 0 {
			t.Fatalf("%d probes in flight after stop", got)
		}
	})
}

// Data that arrives on the forced probe after a reset reads the link up for
// that probe. When the probe then fails, the reset already scheduled stays.
func TestLiveness_DataOnTheForcedProbeKeepsTheResetSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSession()
		link := &fakeTunnel{}
		link.cut.Store(true)
		timings := defaultLivenessTimings()
		timings.probeTimeout = 50 * time.Millisecond
		timings.stall = 50 * time.Millisecond
		timings.quick = 50 * time.Millisecond
		timings.silence = 50 * time.Millisecond
		timings.idle = time.Hour
		var resetsMu sync.Mutex
		var resetTimes []time.Time
		waitForResets := func() []time.Time {
			synctest.Wait()
			resetsMu.Lock()
			defer resetsMu.Unlock()
			return slices.Clone(resetTimes)
		}
		var late sync.Once
		s.startLiveness(livenessParams{timings: timings, probe: link.probe, traffic: link.traffic, reset: func() {
			late.Do(func() { link.rx.Add(1) })
			resetsMu.Lock()
			resetTimes = append(resetTimes, time.Now())
			resetsMu.Unlock()
		}})
		defer s.stopLiveness()

		time.Sleep(timings.stall + timings.probeTimeout)
		resets := waitForResets()
		if len(resets) != 1 {
			t.Fatalf("first reset: %v", resets)
		}
		first := resets[0]
		time.Sleep(time.Until(first.Add(10*time.Second)) - time.Millisecond)
		if resets = waitForResets(); len(resets) != 1 {
			t.Fatalf("reset before the scheduled 10s wait: %v", resets)
		}
		time.Sleep(time.Millisecond)
		resets = waitForResets()
		if len(resets) != 2 || !resets[1].Equal(first.Add(10*time.Second)) {
			t.Fatalf("scheduled reset did not fire after data on the forced probe: %v", resets)
		}
	})
}

// A reset requested while that forced probe is in flight leaves the link up.
// Staying up for the hold still clears the schedule.
func TestLiveness_ResetDuringRecoveryStillClearsTheSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSession()
		link := &fakeTunnel{}
		link.cut.Store(true)
		timings := defaultLivenessTimings()
		timings.probeTimeout = 50 * time.Millisecond
		timings.stall = 50 * time.Millisecond
		timings.quick = 50 * time.Millisecond
		timings.silence = 50 * time.Millisecond
		timings.idle = time.Hour
		var resetsMu sync.Mutex
		var resetTimes []time.Time
		waitForResets := func() []time.Time {
			synctest.Wait()
			resetsMu.Lock()
			defer resetsMu.Unlock()
			return slices.Clone(resetTimes)
		}
		var armed atomic.Bool
		forceStarted := make(chan struct{})
		var signal sync.Once
		s.startLiveness(livenessParams{
			timings: timings,
			probe: func(ctx context.Context) (time.Duration, error) {
				if armed.Load() {
					signal.Do(func() { close(forceStarted) })
				}
				return link.probe(ctx)
			},
			traffic: link.traffic,
			reset: func() {
				resetsMu.Lock()
				resetTimes = append(resetTimes, time.Now())
				resetsMu.Unlock()
				if armed.CompareAndSwap(false, true) {
					link.rx.Add(1)
				}
			},
		})
		defer s.stopLiveness()

		<-forceStarted
		link.cut.Store(false)
		s.x.requestServerConnectionReset()
		waitState(t, s, liveness.StateUp, 2*time.Second)
		resets := waitForResets()
		if len(resets) != 2 {
			t.Fatalf("resets after the requested reset: %v", resets)
		}
		time.Sleep(downResetHold)
		if resets = waitForResets(); len(resets) != 2 {
			t.Fatalf("resets while the link stayed up: %v", resets)
		}

		link.cut.Store(true)
		link.tx.Add(1)
		waitState(t, s, liveness.StateDown, 30*time.Second)
		resets = waitForResets()
		if len(resets) != 3 {
			t.Fatalf("staying up did not clear the schedule: %v", resets)
		}
		time.Sleep(time.Until(resets[2].Add(10*time.Second)) - time.Millisecond)
		if resets = waitForResets(); len(resets) != 3 {
			t.Fatalf("new schedule reset before 10s: %v", resets)
		}
		time.Sleep(time.Millisecond)
		resets = waitForResets()
		if len(resets) != 4 || resets[3].Sub(resets[2]) != 10*time.Second {
			t.Fatalf("new schedule did not reset at 10s: %v", resets)
		}
	})
}

// A request buffered while the loop is outside its select is chosen against
// the closed quit about half the time. The reset must not run after stop.
func TestLiveness_StopWithABufferedResetDoesNotReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for range 100 {
			s := newTestSession()
			held := make(chan struct{})
			release := make(chan struct{})
			var n atomic.Int32
			var resets atomic.Int32
			s.startLiveness(livenessParams{
				timings: livenessTimingsQuickAt(time.Hour),
				probe: func(context.Context) (time.Duration, error) {
					return time.Millisecond, nil
				},
				traffic: func() (uint64, uint64, bool) {
					if n.Add(1) == 2 {
						close(held)
						<-release
					}
					return 0, 0, false
				},
				reset: func() { resets.Add(1) },
			})
			<-held
			s.x.requestServerConnectionReset()
			stopped := make(chan struct{})
			go func() {
				s.stopLiveness()
				close(stopped)
			}()
			synctest.Wait()
			close(release)
			<-stopped
			if got := resets.Load(); got != 0 {
				t.Fatalf("reset ran %d times after stop closed quit", got)
			}
		}
	})
}
