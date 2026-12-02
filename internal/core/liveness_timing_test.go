package core

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
)

// livenessTimingsQuickAt is the default timings with every wait but the probe's
// timeout and the quick interval out of the way of a test's own clock.
func livenessTimingsQuickAt(quick time.Duration) livenessTimings {
	return livenessTimings{
		probeTimeout: defaultLivenessTimings().probeTimeout,
		quick:        quick,
		idle:         time.Hour,
		silence:      time.Hour,
		stall:        time.Hour,
	}
}

// fakeTunnel answers a probe after latency until it is cut, and from then on
// never; its byte counters are the ones the loop reads. A probe that gets its
// answer moves both counters, as a real one does.
type fakeTunnel struct {
	latency time.Duration
	cut     atomic.Bool
	rx, tx  atomic.Uint64
	probes  atomic.Int64
}

func (f *fakeTunnel) probe(ctx context.Context) (time.Duration, error) {
	f.probes.Add(1)
	f.tx.Add(1)
	if f.cut.Load() {
		<-ctx.Done()
		return 0, errors.New("probe timed out")
	}
	select {
	case <-time.After(f.latency):
		if f.cut.Load() {
			return 0, errors.New("probe timed out")
		}
		f.rx.Add(1)
		return f.latency, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (f *fakeTunnel) traffic() (uint64, uint64, bool) { return f.rx.Load(), f.tx.Load(), true }

// carry makes the tunnel carry data every period until the returned stop: the
// application sends, and gets answers back while answered says so.
func (f *fakeTunnel) carry(period time.Duration, answered func() bool) (stop func()) {
	quit := make(chan struct{})
	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		for {
			select {
			case <-quit:
				return
			case <-time.After(period):
				f.tx.Add(1)
				if answered() {
					f.rx.Add(1)
				}
			}
		}
	}()
	return func() { close(quit); done.Wait() }
}

func (f *fakeTunnel) linkIsUp() func() bool { return func() bool { return !f.cut.Load() } }

func linkIs(x *CoreController, want liveness.State) bool {
	return liveness.State(x.linkState.Load()) == want
}

func startOn(x *CoreController, f *fakeTunnel, timings livenessTimings) {
	x.startLiveness(livenessParams{engine: "test", timings: timings, probe: f.probe, traffic: f.traffic})
}

func waitState(t *testing.T, x *CoreController, want liveness.State, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for !linkIs(x, want) {
		time.Sleep(100 * time.Millisecond)
		if time.Since(start) > within {
			t.Fatalf("link not %v within %v", want, within)
		}
	}
	return time.Since(start)
}

// A cut under traffic reads as down within twice the quick interval and the
// probe timeout: the silence is noticed within a window, then two probes fail.
func TestLiveness_CutUnderTrafficReadsAsDownWithinTwiceQuickAndTimeout(t *testing.T) {
	timings := defaultLivenessTimings()
	limit := 2 * (timings.quick + timings.probeTimeout)
	for offset := time.Duration(0); offset < 4*time.Second; offset += 500 * time.Millisecond {
		synctest.Test(t, func(t *testing.T) {
			link := &fakeTunnel{latency: 300 * time.Millisecond}
			x := &CoreController{}
			startOn(x, link, timings)
			stop := link.carry(200*time.Millisecond, link.linkIsUp())
			time.Sleep(20*time.Second + offset)
			waitState(t, x, liveness.StateUp, time.Second)
			link.cut.Store(true)
			took := waitState(t, x, liveness.StateDown, 2*time.Minute)
			t.Logf("cut %v after the start: down after %v", offset, took)
			if took > limit {
				t.Fatalf("cut under traffic read as down after %v, want within %v", took, limit)
			}
			stop()
			x.stopLiveness()
		})
	}
}

// A cut while idle reads as down by the next idle probe, and its confirmation.
func TestLiveness_CutWhileIdleReadsAsDownByTheNextIdleProbe(t *testing.T) {
	timings := defaultLivenessTimings()
	limit := timings.idle + 2*timings.probeTimeout + timings.quick
	for offset := time.Duration(0); offset < timings.idle; offset += 3 * time.Second {
		synctest.Test(t, func(t *testing.T) {
			link := &fakeTunnel{latency: 300 * time.Millisecond}
			x := &CoreController{}
			startOn(x, link, timings)
			time.Sleep(timings.idle + offset)
			waitState(t, x, liveness.StateUp, time.Second)
			link.cut.Store(true)
			took := waitState(t, x, liveness.StateDown, 5*time.Minute)
			t.Logf("idle cut %v: down after %v", offset, took)
			if took > limit {
				t.Fatalf("idle cut read as down after %v, want within %v", took, limit)
			}
			x.stopLiveness()
		})
	}
}

// A link that answers slowly is not down. With no traffic the probe's own
// timeout is the limit, and a caller whose link is slower raises it.
func TestLiveness_SlowIdleLinkIsNeverDownWithinTheProbeTimeout(t *testing.T) {
	timings := defaultLivenessTimings()
	for _, latency := range []time.Duration{timings.stall + time.Second, timings.probeTimeout - 500*time.Millisecond} {
		synctest.Test(t, func(t *testing.T) {
			link := &fakeTunnel{latency: latency}
			x := &CoreController{}
			startOn(x, link, timings)
			for range 40 {
				time.Sleep(timings.idle / 2)
				if linkIs(x, liveness.StateDown) {
					t.Fatalf("an idle link answering in %v read as down", latency)
				}
			}
			x.stopLiveness()
		})
	}
	raised := timings
	raised.probeTimeout = 40 * time.Second
	synctest.Test(t, func(t *testing.T) {
		link := &fakeTunnel{latency: 3 * timings.probeTimeout}
		x := &CoreController{}
		startOn(x, link, raised)
		for range 40 {
			time.Sleep(timings.idle / 2)
			if linkIs(x, liveness.StateDown) {
				t.Fatal("a link answering in three of the default timeouts read as down with the timeout raised")
			}
		}
		x.stopLiveness()
	})
}

// A link carrying data is never down, however late a probe's answer would come:
// 1.5, 2 and 3 times the old limit of an answer, and a probe that never answers.
func TestLiveness_LinkThatCarriesDataIsNeverDown(t *testing.T) {
	old := 5250 * time.Millisecond
	for _, latency := range []time.Duration{old * 3 / 2, 2 * old, 3 * old, time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			link := &fakeTunnel{latency: latency}
			x := &CoreController{}
			startOn(x, link, defaultLivenessTimings())
			stop := link.carry(700*time.Millisecond, func() bool { return true })
			for range 600 {
				time.Sleep(time.Second)
				if linkIs(x, liveness.StateDown) {
					t.Fatalf("a link carrying data, probes answering in %v, read as down", latency)
				}
			}
			stop()
			x.stopLiveness()
		})
	}
}

// A saturated link, where data arrives but a probe would only time out, is up
// and sends no probe beyond the first.
func TestLiveness_SaturatedLinkSendsNoProbesAndIsUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		link := &fakeTunnel{latency: time.Hour}
		x := &CoreController{}
		startOn(x, link, defaultLivenessTimings())
		stop := link.carry(100*time.Millisecond, func() bool { return true })
		time.Sleep(10 * time.Minute)
		if !linkIs(x, liveness.StateUp) {
			t.Fatal("saturated link not up")
		}
		if got := link.probes.Load(); got > 2 {
			t.Fatalf("a saturated link was probed %d times", got)
		}
		stop()
		x.stopLiveness()
	})
}

// One lost probe on a working link is a blip, not an outage.
func TestLiveness_OneLostProbeIsNotDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		x := &CoreController{}
		x.startLiveness(livenessParams{engine: "test", probe: func(ctx context.Context) (time.Duration, error) {
			if calls.Add(1) == 2 {
				return 0, errors.New("reset")
			}
			return time.Millisecond, nil
		}})
		for range 200 {
			time.Sleep(time.Second)
			if linkIs(x, liveness.StateDown) {
				t.Fatal("one failed probe read as down")
			}
		}
		x.stopLiveness()
	})
}

// A restored link reads as up as soon as data arrives, and with none, at the
// next quick probe that is answered.
func TestLiveness_RestoredLinkReadsAsUpQuickly(t *testing.T) {
	timings := defaultLivenessTimings()
	t.Run("data arrives", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			link := &fakeTunnel{latency: 300 * time.Millisecond}
			x := &CoreController{}
			startOn(x, link, timings)
			stop := link.carry(200*time.Millisecond, link.linkIsUp())
			time.Sleep(10 * time.Second)
			link.cut.Store(true)
			waitState(t, x, liveness.StateDown, time.Minute)
			link.cut.Store(false)
			if took := waitState(t, x, liveness.StateUp, time.Minute); took > timings.quick {
				t.Fatalf("restored link under traffic read as up after %v, want within %v", took, timings.quick)
			}
			stop()
			x.stopLiveness()
		})
	})
	for offset := time.Duration(0); offset < 14*time.Second; offset += time.Second {
		synctest.Test(t, func(t *testing.T) {
			link := &fakeTunnel{latency: 300 * time.Millisecond}
			link.cut.Store(true)
			x := &CoreController{}
			startOn(x, link, timings)
			time.Sleep(time.Minute + offset)
			if !linkIs(x, liveness.StateDown) {
				t.Fatal("dead link not down")
			}
			link.cut.Store(false)
			if took, limit := waitState(t, x, liveness.StateUp, time.Minute), timings.stall+timings.quick+link.latency+time.Second; took > limit {
				t.Fatalf("restored idle link read as up after %v, want within %v", took, limit)
			}
			x.stopLiveness()
		})
	}
}

// Requests an hour through the tunnel, at rest and under traffic.
func TestLiveness_ProbesPerHour(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		link := &fakeTunnel{latency: 150 * time.Millisecond}
		x := &CoreController{}
		startOn(x, link, defaultLivenessTimings())
		time.Sleep(time.Hour)
		rest := link.probes.Load()
		t.Logf("at rest: %d probes in an hour", rest)
		if limit := int64(time.Hour/defaultLivenessTimings().idle) + 1; rest > limit {
			t.Fatalf("an idle tunnel was probed %d times in an hour, want at most %d", rest, limit)
		}
		stop := link.carry(500*time.Millisecond, func() bool { return true })
		before := link.probes.Load()
		time.Sleep(time.Hour)
		loaded := link.probes.Load() - before
		t.Logf("under traffic: %d probes in an hour", loaded)
		if loaded != 0 {
			t.Fatalf("a tunnel carrying data was probed %d times", loaded)
		}
		stop()
		x.stopLiveness()
	})
}

func TestLivenessTimingsFromOpts(t *testing.T) {
	d := defaultLivenessTimings()
	if got := livenessTimingsFromOpts(nil); got != d {
		t.Fatalf("no options = %+v, want the defaults %+v", got, d)
	}
	got := livenessTimingsFromOpts(map[string]string{
		"livenessProbeTimeoutSec":  "12",
		"livenessQuickIntervalSec": "1",
		"livenessIntervalSec":      "120",
		"livenessSilenceSec":       "5",
		"livenessStallSec":         "4",
	})
	want := livenessTimings{probeTimeout: 12 * time.Second, quick: time.Second, idle: 120 * time.Second, silence: 5 * time.Second, stall: 4 * time.Second}
	if got != want {
		t.Fatalf("options = %+v, want %+v", got, want)
	}
	outside := map[string]string{
		"livenessProbeTimeoutSec":  "1",
		"livenessQuickIntervalSec": "0",
		"livenessIntervalSec":      "9",
		"livenessSilenceSec":       "31",
		"livenessStallSec":         "x",
	}
	if got := livenessTimingsFromOpts(outside); got != d {
		t.Fatalf("out-of-range options = %+v, want the defaults", got)
	}
}

// A lookup that fails at once is not asked again until its attempt's wait has
// gone by.
func TestLookupRetransmitting_PausesBetweenLookupsThatFailAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		calls := 0
		_, err := lookupRetransmitting(ctx, 500*time.Millisecond, func(context.Context) ([]netip.Addr, error) {
			calls++
			return nil, errors.New("refused")
		})
		if err == nil {
			t.Fatal("want the refusal")
		}
		if calls > 6 {
			t.Fatalf("lookup asked %d times in 8 s, want about five", calls)
		}
	})
}
