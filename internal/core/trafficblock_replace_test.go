package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// fakeReplaceFilters stands in for the filtering engine: it numbers the filter
// sets it lays and records each lay and lift in order.
type fakeReplaceFilters struct {
	mu     sync.Mutex
	calls  []string
	laid   int
	held   int
	tunnel uint64
	err    error
}

func useFakeReplaceFilters(t *testing.T) *fakeReplaceFilters {
	t.Helper()
	f := &fakeReplaceFilters{tunnel: 7}
	trafficBlockMu.Lock()
	previous := layReplaceHold
	layReplaceHold = f.lay
	trafficBlockMu.Unlock()
	t.Cleanup(func() {
		endReplaceHold("the test is over")
		trafficBlockMu.Lock()
		layReplaceHold = previous
		trafficBlockMu.Unlock()
	})
	return f
}

func (f *fakeReplaceFilters) lay(local bool) (replaceHoldFilters, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return replaceHoldFilters{}, f.err
	}
	f.laid++
	f.held++
	set := f.laid
	f.calls = append(f.calls, fmt.Sprintf("lay %d local=%t", set, local))
	return replaceHoldFilters{tunnel: f.tunnel, lift: func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.held--
		f.calls = append(f.calls, fmt.Sprintf("lift %d", set))
	}}, nil
}

func (f *fakeReplaceFilters) note(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeReplaceFilters) holds() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held > 0
}

func (f *fakeReplaceFilters) want(t *testing.T, calls ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.calls, calls) {
		t.Fatalf("filters = %v, want %v", f.calls, calls)
	}
}

func askReplaceHold(t *testing.T, seconds int) {
	t.Helper()
	if err := commitReplaceHold(seconds, true); err != nil {
		t.Fatal(err)
	}
}

// requestStart is a start taken but not finished.
func requestStart(t *testing.T, x *CoreController, s *engineSession) (finish func(err error)) {
	t.Helper()
	mark, _, done, err := x.beginStart(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func(err error) {
		defer done()
		if err == nil {
			s.up(mark)
		}
		x.finishStart(s, "test", mark, err)
	}
}

// requestStop runs a whole stop, with closeInterface where the engine would
// close its TUN.
func requestStop(t *testing.T, x *CoreController, s *engineSession, closeInterface func()) {
	t.Helper()
	life := recordLifecycle(t)
	result := x.stopEngineSession(s, "test", func(int64) error {
		closeInterface()
		s.running.Store(false)
		return nil
	})
	if result != glitchCoreResultSuccess {
		t.Fatalf("stop = %d", result)
	}
	life.waitFor(t, EngineDisconnected, 1)
}

func runningController(t *testing.T) *CoreController {
	t.Helper()
	x := &CoreController{}
	x.xraySession.up(0)
	t.Cleanup(x.stopStats)
	return x
}

func TestReplaceHoldStandsFromBeforeTheOldStopUntilTheNewSessionIsUp(t *testing.T) {
	sessions := map[string]func(x *CoreController) *engineSession{
		"xray":   func(x *CoreController) *engineSession { return &x.xraySession },
		"mihomo": func(x *CoreController) *engineSession { return &x.mihomoSession },
	}
	for from, old := range sessions {
		for to, next := range sessions {
			t.Run(from+" to "+to, func(t *testing.T) {
				f := useFakeReplaceFilters(t)
				x := &CoreController{}
				t.Cleanup(x.stopStats)
				old(x).up(0)

				askReplaceHold(t, 10)
				f.want(t, "lay 1 local=true")
				requestStop(t, x, old(x), func() { f.note("old interface goes") })
				finish := requestStart(t, x, next(x))
				f.note("new interface stands")
				finish(nil)
				f.want(t, "lay 1 local=true", "old interface goes", "new interface stands", "lift 1")
			})
		}
	}
}

func TestReplaceHoldEndsWithAStartThatFailed(t *testing.T) {
	f := useFakeReplaceFilters(t)
	x := runningController(t)
	askReplaceHold(t, 10)
	requestStop(t, x, &x.xraySession, func() {})
	finish := requestStart(t, x, &x.mihomoSession)
	if !f.holds() {
		t.Fatal("the hold ended before the start did")
	}
	finish(errors.New("no outbound"))
	f.want(t, "lay 1 local=true", "lift 1")
}

func TestReplaceHoldEndsWithADisconnect(t *testing.T) {
	t.Run("before the new start", func(t *testing.T) {
		f := useFakeReplaceFilters(t)
		x := runningController(t)
		askReplaceHold(t, 10)
		requestStop(t, x, &x.xraySession, func() {})
		if !f.holds() {
			t.Fatal("the old session's own stop ended the hold")
		}
		if x.stopEngineSession(&x.xraySession, "test", nil) != glitchCoreResultError {
			t.Fatal("a stop with nothing running was taken")
		}
		f.want(t, "lay 1 local=true", "lift 1")
	})
	t.Run("during the new start", func(t *testing.T) {
		f := useFakeReplaceFilters(t)
		x := runningController(t)
		askReplaceHold(t, 10)
		requestStop(t, x, &x.xraySession, func() {})
		finish := requestStart(t, x, &x.xraySession)
		x.stopEngineSession(&x.xraySession, "test", func(int64) error { return nil })
		f.want(t, "lay 1 local=true", "lift 1")
		finish(errSessionEnded)
	})
	t.Run("of a start with no old session to stop", func(t *testing.T) {
		f := useFakeReplaceFilters(t)
		x := &CoreController{}
		askReplaceHold(t, 10)
		finish := requestStart(t, x, &x.xraySession)
		x.stopEngineSession(&x.xraySession, "test", func(int64) error { return nil })
		f.want(t, "lay 1 local=true", "lift 1")
		finish(errSessionEnded)
	})
}

func TestReplaceHoldEndsAtItsLimit(t *testing.T) {
	f := useFakeReplaceFilters(t)
	begin := func(limit time.Duration) {
		trafficBlockMu.Lock()
		defer trafficBlockMu.Unlock()
		if err := sessionReplace.begin(false, limit); err != nil {
			t.Fatal(err)
		}
	}
	begin(50 * time.Millisecond)
	begin(time.Hour)
	time.Sleep(200 * time.Millisecond)
	if !f.holds() {
		t.Fatal("the first request's limit ended the second's hold")
	}
	begin(20 * time.Millisecond)
	for deadline := time.Now().Add(5 * time.Second); f.holds(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the hold outlived its limit")
		}
	}
	if replaceHoldActive() {
		t.Fatal("a hold past its limit still reads as active")
	}
}

func TestReplaceHoldEndsOnTheCallersWord(t *testing.T) {
	f := useFakeReplaceFilters(t)
	askReplaceHold(t, 10)
	askReplaceHold(t, 0)
	f.want(t, "lay 1 local=true", "lift 1")
	askReplaceHold(t, 0)
	f.want(t, "lay 1 local=true", "lift 1")
}

// A second replace while the first one's start is under way: its filters stand
// before the first's go, and its own stop is expected again.
func TestReplaceHoldAskedTwice(t *testing.T) {
	f := useFakeReplaceFilters(t)
	x := runningController(t)
	askReplaceHold(t, 10)
	requestStop(t, x, &x.xraySession, func() {})
	finishFirst := requestStart(t, x, &x.xraySession)

	askReplaceHold(t, 10)
	f.want(t, "lay 1 local=true", "lay 2 local=true", "lift 1")
	x.stopEngineSession(&x.xraySession, "test", func(int64) error { return nil })
	finishFirst(errSessionEnded)
	if !f.holds() {
		t.Fatal("the second replace's stop ended its own hold")
	}
	requestStart(t, x, &x.xraySession)(nil)
	f.want(t, "lay 1 local=true", "lay 2 local=true", "lift 1", "lift 2")
}

// The user picks another server while the first still connects: that start can
// come up between the request and its stop.
func TestReplaceHoldOutlivesAStartFromBeforeIt(t *testing.T) {
	for name, outcome := range map[string]error{"up": nil, "failed": errors.New("no outbound")} {
		t.Run(name, func(t *testing.T) {
			f := useFakeReplaceFilters(t)
			x := &CoreController{}
			t.Cleanup(x.stopStats)
			finishOld := requestStart(t, x, &x.xraySession)
			askReplaceHold(t, 10)
			finishOld(outcome)
			if !f.holds() {
				t.Fatal("a start from before the request ended the hold")
			}
		})
	}
}

func TestReplaceHoldThatCannotBeLaid(t *testing.T) {
	f := useFakeReplaceFilters(t)
	f.err = errors.New("bfe down")
	if err := commitReplaceHold(10, true); !errors.Is(err, f.err) || replaceHoldActive() {
		t.Fatalf("a refused hold = %v, active %t", err, replaceHoldActive())
	}
	f.err = nil
	askReplaceHold(t, 10)
	f.err = errors.New("bfe down")
	if err := commitReplaceHold(10, true); !errors.Is(err, f.err) || !f.holds() {
		t.Fatalf("a second request that failed = %v, held %t; want the first hold kept", err, f.holds())
	}
}

func TestReplaceHoldFollowsTheTunnelsAdapter(t *testing.T) {
	f := useFakeReplaceFilters(t)
	follow := func(tunnel uint64) {
		trafficBlockMu.Lock()
		defer trafficBlockMu.Unlock()
		sessionReplace.followTunnel(tunnel)
	}
	follow(9)
	f.want(t)
	askReplaceHold(t, 10)
	follow(7)
	follow(0)
	f.want(t, "lay 1 local=true")
	f.tunnel = 9
	follow(9)
	follow(9)
	f.want(t, "lay 1 local=true", "lay 2 local=true", "lift 1")
}

func TestReplaceHoldSaysNothingOfTheSwitch(t *testing.T) {
	useFakeReplaceFilters(t)
	x := runningController(t)
	replaceController(t, x)
	const stored = `{"on":false,"localNetworks":true}`
	x.trafficBlockJSON.Store(stored)
	events := 0
	setStatusSink(func(code int32, _ string) {
		if code == TrafficBlockEvent {
			events++
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	if code := x.applyTrafficBlock(trafficBlockRequest{HoldSeconds: new(int)}); code != ResultSuccess {
		t.Fatalf("ending no hold = %d", code)
	}
	seconds := 10
	if code := x.applyTrafficBlock(trafficBlockRequest{HoldSeconds: &seconds}); code != ResultSuccess || !replaceHoldActive() {
		t.Fatalf("hold = %d, active %t", code, replaceHoldActive())
	}
	endReplaceHold("the test ends it")
	if got, _ := x.trafficBlockJSON.Load().(string); events != 0 || got != stored {
		t.Fatalf("%d events, and the switch reads %q", events, got)
	}
}

func TestReplaceHoldRequest(t *testing.T) {
	for raw, want := range map[string]int{`{"holdSeconds":30,"localNetworks":true}`: 30, `{"holdSeconds":0,"localNetworks":true}`: 0} {
		request := trafficBlockRequest{On: true, Trial: 3}
		if err := json.Unmarshal([]byte(raw), &request); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if request.HoldSeconds == nil || *request.HoldSeconds != want || request.On || request.Trial != 0 || !request.LocalNetworks {
			t.Errorf("%s = %+v", raw, request)
		}
	}
	for _, raw := range []string{
		`{"holdSeconds":31}`, `{"holdSeconds":-1}`, `{"holdSeconds":10,"on":true}`, `{"holdSeconds":10,"on":false}`,
		`{"holdSeconds":10,"keep":true}`, `{"holdSeconds":10,"keepWithinSeconds":5}`, `{"holdSeconds":10,"trial":4}`,
	} {
		var request trafficBlockRequest
		if err := json.Unmarshal([]byte(raw), &request); !errors.Is(err, errReplaceHold) {
			t.Errorf("%s: %v", raw, err)
		}
	}
	var request trafficBlockRequest
	if err := json.Unmarshal([]byte(`{"on":false}`), &request); err != nil || request.HoldSeconds != nil {
		t.Errorf("a turn-off = %+v, %v", request, err)
	}
}

func TestReplaceHoldIsRefusedWithoutTheService(t *testing.T) {
	want := int32(trafficBlockNoService)
	if !trafficBlockSupported {
		want = trafficBlockUnsupported
	} else if buildModeService {
		t.Skip("the service build holds by itself")
	}
	f := useFakeReplaceFilters(t)
	if got := SetTrafficBlock(`{"holdSeconds":10,"localNetworks":true}`); got != want || f.holds() {
		t.Fatalf("SetTrafficBlock = %d, held %t; want %d and nothing held", got, f.holds(), want)
	}
}
