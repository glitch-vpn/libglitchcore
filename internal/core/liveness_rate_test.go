package core

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
)

// livenessExtremes are the timings a caller can set at the ends of every
// range, besides the defaults.
var livenessExtremes = map[string]livenessTimings{
	"defaults":    defaultLivenessTimings(),
	"fast":        {probeTimeout: 2 * time.Second, quick: time.Second, idle: 10 * time.Second, silence: time.Second, stall: time.Second},
	"fast, long":  {probeTimeout: 30 * time.Second, quick: time.Second, idle: 10 * time.Second, silence: time.Second, stall: time.Second},
	"slow":        {probeTimeout: 30 * time.Second, quick: 30 * time.Second, idle: 300 * time.Second, silence: 30 * time.Second, stall: 30 * time.Second},
	"long, quick": {probeTimeout: 30 * time.Second, quick: time.Second, idle: 300 * time.Second, silence: 3 * time.Second, stall: 3 * time.Second},
	"short, slow": {probeTimeout: 2 * time.Second, quick: 30 * time.Second, idle: 10 * time.Second, silence: 30 * time.Second, stall: 30 * time.Second},
}

// Requests an hour through the tunnel in each state, at the defaults and at the
// ends of every range: at rest, under traffic, sending with nothing coming
// back, and with the link down. At most two are ever in flight.
func TestLiveness_ProbesPerHour(t *testing.T) {
	for name, timings := range livenessExtremes {
		perHour := int64(time.Hour / max(timings.idle, timings.quick, timings.silence))
		// What a state may ask beyond the longest interval's share: the climb
		// from the short intervals to it, and the first probe.
		const climb = 12
		run := func(t *testing.T, state string, setup func(link *fakeTunnel) (stop func()), limit int64) {
			synctest.Test(t, func(t *testing.T) {
				link := &fakeTunnel{latency: 150 * time.Millisecond}
				x := &CoreController{}
				t0 := time.Now()
				stop := setup(link)
				startOn(x, link, timings)
				time.Sleep(time.Hour)
				got := link.probes.Load()
				t.Logf("%s, %s: %d probes in an hour, at most %d in flight", name, state, got, link.mostInFlight.Load())
				if got > limit {
					t.Fatalf("%s, %s: %d probes in an hour, want at most %d (the first starts: %v)", name, state, got, limit, link.startOffsets(t0)[:min(int(got), 12)])
				}
				if most := link.mostInFlight.Load(); most > maxProbesInFlight {
					t.Fatalf("%s, %s: %d probes in flight at once, want at most %d", name, state, most, maxProbesInFlight)
				}
				stop()
				x.stopLiveness()
			})
		}
		t.Run(name+"/rest", func(t *testing.T) {
			run(t, "rest", func(*fakeTunnel) func() { return func() {} }, perHour+climb)
		})
		t.Run(name+"/under traffic", func(t *testing.T) {
			run(t, "under traffic", func(link *fakeTunnel) func() {
				return link.carry(500*time.Millisecond, func() bool { return true })
			}, 1)
		})
		// The exit answers a flow of its own every half idle interval, and the user's
		// other flows, which go direct or are blocked, add nothing to the counters.
		t.Run(name+"/exit flow beside other traffic", func(t *testing.T) {
			run(t, "exit flow beside other traffic", func(link *fakeTunnel) func() {
				stop := link.carry(timings.idle/2, func() bool { return true })
				return stop
			}, 1)
		})
		t.Run(name+"/send only", func(t *testing.T) {
			run(t, "send only", func(link *fakeTunnel) func() {
				return link.carry(time.Second, func() bool { return false })
			}, perHour+climb)
		})
		t.Run(name+"/down", func(t *testing.T) {
			run(t, "down", func(link *fakeTunnel) func() {
				link.cut.Store(true)
				return func() {}
			}, perHour+climb)
		})
	}
}

// Probes the tunnel's silence asks for are at least the floor apart, and each
// follows a longer wait than the last until the idle interval.
func TestLiveness_SilenceProbesBackOffFromTheFloorToTheIdleInterval(t *testing.T) {
	timings := livenessExtremes["fast"]
	synctest.Test(t, func(t *testing.T) {
		link := &fakeTunnel{latency: 150 * time.Millisecond}
		x := &CoreController{}
		t0 := time.Now()
		startOn(x, link, timings)
		stop := link.carry(time.Second, func() bool { return false })
		time.Sleep(2 * time.Minute)
		starts := link.startOffsets(t0)
		stop()
		x.stopLiveness()
		t.Logf("starts: %v", starts)
		var previous time.Duration
		for i := 2; i < len(starts); i++ {
			gap := starts[i] - starts[i-1]
			if gap < silenceProbeFloor {
				t.Fatalf("probe %d began %v after the last, want at least the floor %v", i, gap, silenceProbeFloor)
			}
			if gap < previous {
				t.Fatalf("probe %d began %v after the last, after a wait of %v", i, gap, previous)
			}
			previous = gap
		}
		if previous != timings.idle+link.latency {
			t.Fatalf("the waits ended at %v, want the idle interval", previous)
		}
	})
}

// A link that reads down is probed at growing distances from the quick interval
// to the idle one, and data arriving ends it at once.
func TestLiveness_DownLinkIsProbedAtGrowingDistances(t *testing.T) {
	timings := defaultLivenessTimings()
	synctest.Test(t, func(t *testing.T) {
		link := &fakeTunnel{latency: 300 * time.Millisecond}
		link.cut.Store(true)
		x := &CoreController{}
		t0 := time.Now()
		startOn(x, link, timings)
		time.Sleep(3 * time.Minute)
		starts := link.startOffsets(t0)
		t.Logf("starts: %v", starts)
		link.cut.Store(false)
		stop := link.carry(200*time.Millisecond, link.linkIsUp())
		if took := waitState(t, x, liveness.StateUp, time.Minute); took > 2*time.Second {
			t.Fatalf("data arriving read as up after %v", took)
		}
		stop()
		x.stopLiveness()
		var previous time.Duration
		for i := 3; i < len(starts); i++ {
			gap := starts[i] - starts[i-1]
			if gap < previous {
				t.Fatalf("the wait before probe %d, %v, is shorter than the one before it, %v", i, gap, previous)
			}
			previous = gap
		}
		if previous != timings.idle {
			t.Fatalf("the waits ended at %v, want the idle interval %v", previous, timings.idle)
		}
	})
}

// A probe that never answers beside the user's own data in bursts, which reads
// the link up each time it comes: the probe's path is what is wrong, so it is
// asked about as often as a link that stays down and no oftener, however the
// state flips in between.
func TestLiveness_ProbeThatNeverAnswersIsNotAskedMoreOftenForDataArrivingInBursts(t *testing.T) {
	for name, timings := range livenessExtremes {
		perHour := int64(time.Hour / max(timings.idle, timings.quick, timings.silence))
		const climb = 12
		for _, every := range []time.Duration{20 * time.Second, 35 * time.Second, 90 * time.Second, 5 * time.Minute} {
			t.Run(name+"/data every "+every.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					link := &fakeTunnel{latency: 150 * time.Millisecond}
					link.cut.Store(true)
					x := &CoreController{}
					startOn(x, link, timings)
					stop := link.carry(every, func() bool { return true })
					time.Sleep(time.Hour)
					got := link.probes.Load()
					t.Logf("%s, data every %v: %d probes in an hour", name, every, got)
					if got > perHour+climb {
						t.Fatalf("%s, data every %v: %d probes in an hour, want at most %d", name, every, got, perHour+climb)
					}
					stop()
					x.stopLiveness()
				})
			})
		}
	}
}

// What the backoff of a link that reads down has reached is kept when the
// user's data reads it up: a probe that has failed since it last answered
// starts no sooner than the idle interval after the one before, however often
// the state flips.
func TestLiveness_DownBackoffSurvivesDataThatReadsTheLinkUp(t *testing.T) {
	timings := defaultLivenessTimings()
	synctest.Test(t, func(t *testing.T) {
		link := &fakeTunnel{latency: 150 * time.Millisecond}
		link.cut.Store(true)
		x := &CoreController{}
		t0 := time.Now()
		startOn(x, link, timings)
		stop := link.carry(2*time.Minute, func() bool { return true })
		time.Sleep(30 * time.Minute)
		starts := link.startOffsets(t0)
		stop()
		x.stopLiveness()
		t.Logf("starts: %v", starts)
		for i := 1; i < len(starts); i++ {
			if starts[i] < 10*time.Minute {
				continue
			}
			if gap := starts[i] - starts[i-1]; gap < timings.idle {
				t.Fatalf("probe %d began %v after the one before, want at least the idle interval %v", i, gap, timings.idle)
			}
		}
	})
}

// An exit flow that sends every second and is answered only now and then is
// asked about as the silence window comes round, and never oftener than the
// floor between probes allows.
func TestLiveness_FlowAnsweredRarelyIsProbedNoOftenerThanTheFloor(t *testing.T) {
	for _, every := range []time.Duration{4 * time.Second, 6 * time.Second, 15 * time.Second, time.Minute} {
		t.Run(every.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				link := &fakeTunnel{latency: 150 * time.Millisecond}
				x := &CoreController{}
				startOn(x, link, defaultLivenessTimings())
				stopSends := link.carry(time.Second, func() bool { return false })
				stopAnswers := link.carry(every, func() bool { return true })
				time.Sleep(time.Hour)
				got, most := link.probes.Load(), int64(time.Hour/silenceProbeFloor)
				t.Logf("sending every second, answered every %v: %d probes in an hour", every, got)
				if got > most {
					t.Fatalf("%d probes in an hour, want at most %d", got, most)
				}
				stopSends()
				stopAnswers()
				x.stopLiveness()
			})
		})
	}
}
