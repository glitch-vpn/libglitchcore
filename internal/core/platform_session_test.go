package core

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
)

// A start or a stop that a test left behind still reads the hook, so it is
// written once, like the gates of starts and stops.
var overHook gateHook

func init() {
	platformSessionOver = func(session int64) { overHook.call("", session) }
}

// platformRig is a controller whose starts name the platform's session.
type platformRig struct {
	x *CoreController
	// The lifecycle, and the server each engine names as it comes up.
	life *lifecycleLog
	// The engines that came up less those closed.
	open atomic.Int32

	mu   sync.Mutex
	over []int64
}

func newPlatformRig(t *testing.T) *platformRig {
	t.Helper()
	r := &platformRig{x: new(CoreController)}
	replaceController(t, r.x)
	t.Cleanup(r.x.closeCurrent)
	r.life = new(lifecycleLog)
	setStatusSink(func(code int32, _ string) {
		if code == ServerEvent || code >= EngineConnecting && code <= EngineStopRejectedNotRunning {
			r.life.mu.Lock()
			defer r.life.mu.Unlock()
			r.life.codes = append(r.life.codes, code)
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	overHook.set(func(_ string, session int64) {
		if got := EngineTrafficLine(); got != "" {
			t.Errorf("session %d was over while the service read %q", session, got)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.over = append(r.over, session)
	})
	t.Cleanup(func() { overHook.set(nil) })
	return r
}

// start asks for xray, which comes up, or fails with failure. Session 0 is a
// caller that names none.
func (r *platformRig) start(session int64, failure error, opts ...string) int32 {
	return r.startEngine("xray", session, func() error { return failure }, opts...)
}

func (r *platformRig) startEngine(engine string, session int64, launch func() error, opts ...string) int32 {
	links := func(string) ([]string, error) { return nil, nil }
	return r.request(engine, session, links, launch, func() {}, opts...)
}

// platformRun is an engine that carries nothing and counts itself.
type platformRun struct {
	idleRun
	open *atomic.Int32
}

func (run platformRun) close() { run.open.Add(-1) }

// request is a whole start. launch ends before the engine is made the current
// one, and selecting runs after that, before the engine names its server.
func (r *platformRig) request(engine string, session int64, links func(string) ([]string, error), launch func() error, selecting func(), opts ...string) int32 {
	request := EngineStartRequest{Opts: map[string]string{}}
	if session != 0 {
		request.Opts["platformSession"] = strconv.FormatInt(session, 10)
	}
	for _, opt := range opts {
		request.Opts[opt] = "1"
	}
	return r.x.startSession(engine, request, links, func(s *engineSession, _ *tunCopy) error {
		if err := launch(); err != nil {
			return err
		}
		r.open.Add(1)
		s.run = platformRun{open: &r.open}
		r.x.watch(s, sessionWatches{selectServer: func() {
			selecting()
			s.setServerSelection(&serverinfo.Selection{Engine: engine, Total: 1})
		}})
		return nil
	})
}

func (r *platformRig) mustStart(t *testing.T, session int64, failure error) {
	t.Helper()
	if got := r.start(session, failure); got != glitchCoreResultSuccess {
		t.Fatalf("start of session %d = %d", session, got)
	}
}

func (r *platformRig) mustStop(t *testing.T) {
	t.Helper()
	if got := r.x.stopSession("xray"); got != glitchCoreResultSuccess {
		t.Fatalf("stop = %d", got)
	}
}

// settled waits until no start and no stop is under way.
func (r *platformRig) settled(t *testing.T) {
	t.Helper()
	waitFor(t, "the starts to return", func() bool { return !r.x.starts.underWay() })
	r.stopsSettled(t)
}

func (r *platformRig) stopsSettled(t *testing.T) {
	t.Helper()
	waitFor(t, "the stops to end", func() bool {
		r.x.turn.Lock()
		defer r.x.turn.Unlock()
		return r.x.stopping == 0
	})
}

func (r *platformRig) requireOver(t *testing.T, want ...int64) {
	t.Helper()
	r.x.turn.Lock()
	defer r.x.turn.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Equal(r.over, want) {
		t.Fatalf("the platform was told that %v are over, want %v", r.over, want)
	}
}

var errTestStart = errors.New("test failed start")

func TestPlatformSession_OverOnceItsStartFails(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 7, errTestStart)
	r.life.waitFor(t, EngineError, 1)
	r.settled(t)
	r.requireOver(t, 7)
}

func TestPlatformSession_OverOnceItIsStopped(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 7, nil)
	r.life.waitFor(t, EngineConnected, 1)
	r.settled(t)
	r.requireOver(t)
	r.mustStop(t)
	r.life.waitFor(t, EngineDisconnected, 1)
	r.settled(t)
	r.requireOver(t, 7)
}

// The stop leaves the end to the start behind it, which is of a later session.
func TestPlatformSession_NotOverWhileALaterStartIsInFlight(t *testing.T) {
	r := newPlatformRig(t)
	release := holdStarts(t, "xray")
	r.mustStart(t, 1, nil)
	release(0)
	r.life.waitFor(t, EngineConnected, 1)
	releaseStop := holdStops(t, "xray")
	r.mustStop(t)
	r.mustStart(t, 2, errTestStart)
	releaseStop()
	r.stopsSettled(t)
	r.requireOver(t)
	release(1)
	r.settled(t)
	r.requireOver(t, 2)
}

// A start of what already runs is accepted, so the engine is that session's.
func TestPlatformSession_TakesOverTheRunningEngine(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 1, nil)
	r.life.waitFor(t, EngineConnected, 1)
	r.mustStart(t, 2, nil)
	r.life.waitFor(t, EngineAlreadyRunning, 1)
	r.mustStop(t)
	r.settled(t)
	r.requireOver(t, 2)
}

func TestPlatformSession_ARefusedStartNamesNothing(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 1, nil)
	r.life.waitFor(t, EngineConnected, 1)
	if got := r.start(2, nil, legacyRuleKeys[0]); got != glitchCoreResultError {
		t.Fatalf("start with bad options = %d, want it refused", got)
	}
	r.mustStop(t)
	r.settled(t)
	r.requireOver(t, 1)
}

// A stop can settle after the start behind it has reported its failure and
// before that start returns. The service still reads "starting" then.
func TestPlatformSession_NotOverUntilAFailedStartReturns(t *testing.T) {
	r := newPlatformRig(t)
	r.x.stopping, r.x.stoppingLabel = 1, "Xray"
	mark, _, done, err := r.x.beginStart(engineStart{engine: "xray", platformSession: 2}, 0)
	if err != nil {
		t.Fatal(err)
	}
	r.x.reportFailedStart(&engineSession{engine: "xray", mark: mark}, errTestStart)
	r.x.reportDisconnected("Xray", mark)
	if got := EngineTrafficLine(); got != "starting" {
		t.Fatalf("before the start returns the service reads %q", got)
	}
	r.requireOver(t)
	done()
	r.requireOver(t, 2)
}

// holdLaunch starts xray for the session and keeps it inside its launch, where
// it holds coreMutex, until finish says how it went. A selecting one is held
// once it is the current session.
func (r *platformRig) holdLaunch(t *testing.T, session int64, selecting bool) (finish func(error)) {
	t.Helper()
	held, outcome := make(chan struct{}), make(chan error, 1)
	hold := func() error {
		close(held)
		return <-outcome
	}
	launch, named := hold, func() {}
	if selecting {
		launch, named = comesUp, func() { _ = hold() }
	}
	links := func(string) ([]string, error) { return nil, nil }
	if got := r.request("xray", session, links, launch, named); got != glitchCoreResultSuccess {
		t.Fatalf("start of session %d = %d", session, got)
	}
	<-held
	finish = func(err error) {
		select {
		case outcome <- err:
		default:
		}
	}
	t.Cleanup(func() { finish(errTestStart) })
	return finish
}

func comesUp() error { return nil }

// holdAllStarts parks the starts of both engines before any takes coreMutex.
func holdAllStarts(t *testing.T) (release func()) {
	t.Helper()
	gate := make(chan struct{})
	release = sync.OnceFunc(func() { close(gate) })
	startGates.set(func(string, int64) { <-gate })
	t.Cleanup(func() { startGates.set(nil) })
	t.Cleanup(release)
	return release
}

func (r *platformRig) mustStartMihomo(t *testing.T, session int64, launch func() error) {
	t.Helper()
	if got := r.startEngine("mihomo", session, launch); got != glitchCoreResultSuccess {
		t.Fatalf("start of session %d on the other engine = %d", session, got)
	}
}

func (r *platformRig) requireLifecycle(t *testing.T, want ...int32) {
	t.Helper()
	if got := r.life.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("the client heard %v, want %v", got, want)
	}
}

// The client is told nothing of the older start: it could not tell that such an
// event is not about the newer session.
func TestPlatformSession_ANewerOneTakesThePlaceOfAStartInFlight(t *testing.T) {
	for _, older := range []struct {
		name      string
		selecting bool
		outcome   error
	}{
		{name: "launching, would come up"},
		{name: "launching, fails", outcome: errTestStart},
		{name: "current already", selecting: true},
	} {
		for _, engine := range []string{"xray", "mihomo"} {
			for _, failure := range []error{nil, errTestStart} {
				t.Run(fmt.Sprintf("%s, then %s: %v", older.name, engine, failure), func(t *testing.T) {
					r := newPlatformRig(t)
					finish := r.holdLaunch(t, 9, older.selecting)
					if got := r.startEngine(engine, 10, func() error { return failure }); got != glitchCoreResultSuccess {
						t.Fatalf("start of the newer session = %d", got)
					}
					finish(older.outcome)
					if failure != nil {
						r.life.waitFor(t, EngineError, 1)
						r.settled(t)
						r.requireLifecycle(t, EngineConnecting, EngineConnecting, EngineError)
					} else {
						r.life.waitFor(t, EngineConnected, 1)
						r.settled(t)
						r.requireLifecycle(t, EngineConnecting, EngineConnecting, ServerEvent, EngineConnected)
						r.requireOver(t)
						if got := r.x.stopSession(engine); got != glitchCoreResultSuccess {
							t.Fatalf("stop of the newer session = %d", got)
						}
						r.settled(t)
					}
					r.requireOver(t, 10)
					if left := r.open.Load(); left != 0 {
						t.Fatalf("%d engines were left open", left)
					}
				})
			}
		}
	}
}

// The newer session gets the running engine while the older start is still
// being read, and that start then turns out bad.
func TestPlatformSession_AnOlderStartIsRefusedInSilence(t *testing.T) {
	bad := errors.New("test bad request")
	for _, test := range []struct {
		name  string
		older func(r *platformRig, overtake func()) int32
	}{
		{"config", func(r *platformRig, overtake func()) int32 {
			links := func(string) ([]string, error) {
				overtake()
				return nil, bad
			}
			return r.request("xray", 9, links, comesUp, func() {})
		}},
		{"TUN", func(r *platformRig, overtake func()) int32 {
			dup := dupRequestTun
			dupRequestTun = func(int) (int, error) {
				dupRequestTun = dup
				overtake()
				return 0, bad
			}
			defer func() { dupRequestTun = dup }()
			request := EngineStartRequest{TunFD: 7, Opts: map[string]string{"platformSession": "9"}}
			links := func(string) ([]string, error) { return nil, nil }
			return r.x.startSession("xray", request, links, func(*engineSession, *tunCopy) error { return nil })
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := newPlatformRig(t)
			got := test.older(r, func() { r.mustStart(t, 10, nil) })
			if got != glitchCoreResultSuccess {
				t.Fatalf("the older start = %d", got)
			}
			r.life.waitFor(t, EngineConnected, 1)
			r.settled(t)
			r.requireLifecycle(t, EngineConnecting, ServerEvent, EngineConnected)
		})
	}
}

func TestPlatformSession_AnOlderOneFindsTheEngineRunning(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 8, nil)
	r.life.waitFor(t, EngineConnected, 1)
	r.mustStart(t, 10, nil)
	r.life.waitFor(t, EngineConnected, 2)
	before := r.life.snapshot()
	r.mustStart(t, 9, nil)
	r.mustStartMihomo(t, 9, comesUp)
	if got := r.start(9, nil, legacyRuleKeys[0]); got != glitchCoreResultSuccess {
		t.Fatalf("an older start with bad options = %d", got)
	}
	r.settled(t)
	r.requireLifecycle(t, before...)
}

func TestPlatformSession_AnOlderOneIsNotStarted(t *testing.T) {
	r := newPlatformRig(t)
	finish := r.holdLaunch(t, 10, false)
	r.mustStartMihomo(t, 9, func() error {
		t.Error("the older session was started")
		return nil
	})
	finish(nil)
	r.life.waitFor(t, EngineConnected, 1)
	r.mustStartMihomo(t, 9, comesUp)
	r.settled(t)
	r.requireLifecycle(t, EngineConnecting, ServerEvent, EngineConnected)
	if !r.x.runs("xray") {
		t.Fatal("the newer session does not run")
	}
}

// A delayed start of an older session comes before the stop of a newer one has
// settled.
func TestPlatformSession_AnOlderOneIsNotStartedBehindAStop(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 10, nil)
	r.life.waitFor(t, EngineConnected, 1)
	release := sync.OnceFunc(holdStops(t, "xray"))
	t.Cleanup(release)
	r.mustStop(t)
	r.mustStartMihomo(t, 9, func() error { return errTestStart })
	release()
	r.life.waitFor(t, EngineDisconnected, 1)
	r.settled(t)
	r.requireLifecycle(t, EngineConnecting, ServerEvent, EngineConnected, EngineDisconnecting, EngineDisconnected)
	r.requireOver(t, 10)
}

func TestPlatformSession_StartsAgainUnderItsOwnName(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 5, errTestStart)
	r.settled(t)
	r.mustStartMihomo(t, 5, comesUp)
	r.life.waitFor(t, EngineConnected, 1)
	r.settled(t)
	r.requireOver(t, 5)
	if !r.x.runs("mihomo") {
		t.Fatal("a second start of the same session was not run")
	}
}

func TestPlatformSession_StartsThatNameNoneConflictBetweenEngines(t *testing.T) {
	r := newPlatformRig(t)
	finish := r.holdLaunch(t, 0, false)
	r.mustStartMihomo(t, 0, comesUp)
	finish(nil)
	r.life.waitFor(t, EngineConflictOtherCore, 1)
	r.settled(t)
	if !r.x.runs("xray") {
		t.Fatal("the engine that was starting does not run")
	}
}

func TestPlatformSession_ReadsOnlyAPositiveNumber(t *testing.T) {
	for value, want := range map[string]int64{
		"7": 7, "9223372036854775807": 9223372036854775807,
		"": 0, "0": 0, "-7": 0, "9223372036854775808": 0, "-9223372036854775809": 0, "7x": 0, "7.0": 0,
	} {
		o, err := optsFromRequest(EngineStartRequest{Opts: map[string]string{"platformSession": value}}, "xray")
		if err != nil || o.platformSession != want {
			t.Errorf("%q names session %d (%v), want %d", value, o.platformSession, err, want)
		}
	}
}

func TestPlatformSession_AStartThatNamesNoneTakesNoName(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 9, errTestStart)
	r.settled(t)
	r.requireOver(t, 9)
	r.mustStart(t, 0, nil)
	r.life.waitFor(t, EngineConnected, 1)
	if got := EngineStopSession(9); got != ResultError {
		t.Fatalf("stop of the session before it = %d, want it refused", got)
	}
	r.mustStop(t)
	r.settled(t)
	r.requireOver(t, 9)
}

func TestPlatformSession_NothingIsSaidOfAStartThatNamesNone(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 0, errTestStart)
	r.settled(t)
	r.requireOver(t)
}

func TestEngineStopSession_StopsTheSessionItNames(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 1, nil)
	r.life.waitFor(t, EngineConnected, 1)
	if got := EngineStopSession(1); got != ResultSuccess {
		t.Fatalf("stop of the running session = %d", got)
	}
	r.life.waitFor(t, EngineDisconnected, 1)
	r.settled(t)
	r.requireOver(t, 1)
}

func TestEngineStopSession_StopsAClosingSessionOnce(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 1, nil)
	r.life.waitFor(t, EngineConnected, 1)
	r.x.coreMutex.Lock()
	for _, call := range []string{"first", "second"} {
		if got := EngineStopSession(1); got != ResultSuccess {
			t.Errorf("the %s stop = %d", call, got)
		}
	}
	r.x.coreMutex.Unlock()
	r.life.waitFor(t, EngineDisconnected, 1)
	r.settled(t)
	r.requireLifecycle(t, EngineConnecting, ServerEvent, EngineConnected, EngineDisconnecting, EngineDisconnected)
	r.requireOver(t, 1)
}

func TestEngineStopSession_LeavesALaterSession(t *testing.T) {
	r := newPlatformRig(t)
	release := holdStarts(t, "xray")
	r.mustStart(t, 1, nil)
	release(0)
	r.life.waitFor(t, EngineConnected, 1)
	r.mustStop(t)
	r.mustStart(t, 2, nil)
	r.stopsSettled(t)

	refuse := func(when string) {
		t.Helper()
		before := r.life.snapshot()
		if got := EngineStopSession(1); got != ResultError {
			t.Fatalf("stop of an earlier session %s = %d, want it refused", when, got)
		}
		if after := r.life.snapshot(); !slices.Equal(after, before) {
			t.Fatalf("the refused stop %s was heard: %v after %v", when, after, before)
		}
	}
	refuse("during the start of the next")
	release(1)
	r.life.waitFor(t, EngineConnected, 2)
	refuse("while the next runs")
	if !r.x.runsUnder("xray", 1) {
		t.Fatal("the later session was stopped")
	}
}

// The engine that was starting first closes, and leaves the newer start alone in
// flight.
func TestEngineStopSession_AsksForNoEngine(t *testing.T) {
	r := newPlatformRig(t)
	releaseMihomo := make(chan struct{})
	startGates.set(func(engine string, _ int64) {
		if engine == "mihomo" {
			<-releaseMihomo
		}
	})
	t.Cleanup(func() { startGates.set(nil) })
	finish := r.holdLaunch(t, 9, false)
	r.mustStartMihomo(t, 10, comesUp)
	finish(nil)
	waitStartsInFlight(t, r.x, "xray", 0)
	if left := r.open.Load(); left != 0 {
		t.Fatalf("%d engines were left open by the older start", left)
	}
	if got := EngineStopSession(10); got != ResultSuccess {
		t.Fatalf("stop of the start in flight = %d", got)
	}
	if got := EngineStopSession(10); got != ResultSuccess {
		t.Fatalf("a second stop while the first is under way = %d", got)
	}
	close(releaseMihomo)
	r.life.waitFor(t, EngineDisconnected, 1)
	r.settled(t)
	r.requireLifecycle(t, EngineConnecting, EngineConnecting, EngineDisconnecting, EngineDisconnected)
	r.requireOver(t, 10)
	if got := EngineStopSession(10); got != ResultError {
		t.Fatalf("stop with nothing left to stop = %d", got)
	}
}

// Neither start has the core yet, so either could be the one to come up.
func TestEngineStopSession_EndsEveryStartInFlight(t *testing.T) {
	r := newPlatformRig(t)
	release := holdAllStarts(t)
	r.mustStart(t, 9, nil)
	r.mustStartMihomo(t, 10, comesUp)
	if got := EngineStopSession(9); got != ResultError {
		t.Fatalf("stop of the older session = %d, want it refused", got)
	}
	if got := EngineStopSession(10); got != ResultSuccess {
		t.Fatalf("stop of the newer session = %d", got)
	}
	release()
	r.life.waitFor(t, EngineDisconnected, 1)
	r.settled(t)
	r.requireLifecycle(t, EngineConnecting, EngineConnecting, EngineDisconnecting, EngineDisconnected)
	r.requireOver(t, 10)
}

func TestEngineStopSession_NamesNoSessionThatHasNoName(t *testing.T) {
	r := newPlatformRig(t)
	r.mustStart(t, 0, nil)
	r.life.waitFor(t, EngineConnected, 1)
	if got := EngineStopSession(0); got != ResultError || !r.x.runs("xray") {
		t.Fatalf("stop of session 0 = %d, engine runs: %v", got, r.x.runs("xray"))
	}
}
