package core

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
)

// cutLink is a link that answers after latency until cut, then never answers
// (a black hole, as a dead Wi-Fi under a UDP tunnel is), until restored.
type cutLink struct {
	latency time.Duration
	down    atomic.Bool
}

func (l *cutLink) probe(ctx context.Context) (time.Duration, error) {
	if !l.down.Load() {
		select {
		case <-time.After(l.latency):
			return l.latency, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	<-ctx.Done()
	return 0, errors.New("probe timed out")
}

func linkIs(x *CoreController, want liveness.State) bool {
	return liveness.State(x.linkState.Load()) == want
}

// timeToDown starts the loop on a link that answers after latency, cuts it
// cutAt after the start, and returns how long after the cut the state became down.
func timeToDown(t *testing.T, latency, cutAt time.Duration) time.Duration {
	var took time.Duration
	synctest.Test(t, func(t *testing.T) {
		link := &cutLink{latency: latency}
		x := &CoreController{}
		x.startLiveness(livenessParams{engine: "test", interval: defaultLivenessInterval, probe: link.probe})
		time.Sleep(cutAt)
		if !linkIs(x, liveness.StateUp) {
			t.Fatalf("link not up before the cut")
		}
		link.down.Store(true)
		cut := time.Now()
		for !linkIs(x, liveness.StateDown) {
			time.Sleep(100 * time.Millisecond)
			if time.Since(cut) > 5*time.Minute {
				t.Fatal("never went down")
			}
		}
		took = time.Since(cut)
		x.stopLiveness()
	})
	return took
}

// A cut reads as down within one interval, a stall and a probe timeout of the
// cut, wherever in the probe cycle it falls.
func TestLiveness_CutReadsAsDownWithinOneCycle(t *testing.T) {
	limit := defaultLivenessInterval + livenessStallAfter + livenessProbeTimeout + time.Second
	for off := 500 * time.Millisecond; off < 2*defaultLivenessInterval; off += 500 * time.Millisecond {
		if d := timeToDown(t, 300*time.Millisecond, off); d > limit {
			t.Fatalf("cut %v into the run read as down after %v, want within %v", off, d, limit)
		}
	}
}

// A link that answers late but answers never reads as down, whichever of the
// round's two probes it answers.
func TestLiveness_SlowLinkIsNeverDown(t *testing.T) {
	for _, latency := range []time.Duration{livenessStallAfter + time.Second, livenessProbeTimeout - 500*time.Millisecond} {
		synctest.Test(t, func(t *testing.T) {
			x := &CoreController{}
			x.startLiveness(livenessParams{engine: "test", interval: defaultLivenessInterval, probe: (&cutLink{latency: latency}).probe})
			for range 20 {
				time.Sleep(defaultLivenessInterval / 2)
				if linkIs(x, liveness.StateDown) {
					t.Fatalf("a link answering in %v read as down", latency)
				}
			}
			x.stopLiveness()
		})
	}
}

// One lost probe on a working link is a blip, not an outage.
func TestLiveness_OneLostProbeIsNotDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		x := &CoreController{}
		x.startLiveness(livenessParams{engine: "test", interval: defaultLivenessInterval, probe: func(ctx context.Context) (time.Duration, error) {
			if calls.Add(1) == 2 {
				return 0, errors.New("reset")
			}
			return time.Millisecond, nil
		}})
		for range 40 {
			time.Sleep(time.Second)
			if linkIs(x, liveness.StateDown) {
				t.Fatal("one failed probe read as down")
			}
		}
		x.stopLiveness()
	})
}

// A link that comes back reads as up within a probe timeout and the quick
// interval.
func TestLiveness_RestoredLinkReadsAsUpQuickly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		link := &cutLink{latency: 300 * time.Millisecond}
		link.down.Store(true)
		x := &CoreController{}
		x.startLiveness(livenessParams{engine: "test", interval: defaultLivenessInterval, probe: link.probe})
		time.Sleep(30 * time.Second)
		if !linkIs(x, liveness.StateDown) {
			t.Fatal("dead link not down")
		}
		link.down.Store(false)
		back := time.Now()
		for !linkIs(x, liveness.StateUp) {
			time.Sleep(100 * time.Millisecond)
		}
		if d, limit := time.Since(back), livenessProbeTimeout+quickLivenessInterval+time.Second; d > limit {
			t.Fatalf("restored link read as up after %v, want within %v", d, limit)
		}
		x.stopLiveness()
	})
}
