package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
)

func TestStatusPortReceivesTextAndKeepsTheNextEvent(t *testing.T) {
	replaceController(t, nil)
	t.Cleanup(func() { RegisterStatusPort(0, nil) })
	var received []string
	RegisterStatusPort(1, func(_ int64, _ int32, message string) bool {
		if !utf8.ValidString(message) || strings.ContainsRune(message, 0) {
			t.Errorf("invalid Dart string %q", message)
			return false
		}
		received = append(received, message)
		return true
	})
	postStatus(EngineError, "invalid IP: \x68\x10\x84")
	postStatus(LogError, "failed\x00detail")
	postStatus(EngineConnecting, "connecting")
	if !slices.Equal(received, []string{"invalid IP: h\x10\uFFFD", "failed\uFFFDdetail", "connecting"}) {
		t.Fatalf("got %q", received)
	}
}

func TestStartFailureText(t *testing.T) {
	for _, test := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("open tun: %w", errAdapterHeld), "[Xray] Adapter held: open tun: " + errAdapterHeld.Error()},
		{errors.New("open tun: Adapter held"), "[Xray] Failed to start: open tun: Adapter held"},
	} {
		if got := startFailureText("Xray", test.err); got != test.want {
			t.Errorf("startFailureText(%v) = %q, want %q", test.err, got, test.want)
		}
	}
}

func TestEmitStatus_PreservesLifecycleTextAndScrubsErrorDetails(t *testing.T) {
	x := &CoreController{}
	t.Cleanup(logfmt.ForgetSessionSecretsForTest)
	logfmt.AddSessionSecrets("Xray", "Connected", "in", "127", "Failed", "Adapter", "bad-login")
	want := []string{
		"[Xray] Connected",
		"[Xray] Port in use: 127.0.0.1:1080",
		"[Xray] Failed to start: rejected [redacted]",
		"[Xray] Adapter held: [redacted]: " + errAdapterHeld.Error(),
		"[Xray] invalid opts: [redacted]",
		"failed with [redacted]",
	}
	var got []string
	setStatusSink(func(_ int32, text string) { got = append(got, text) })
	t.Cleanup(func() { setStatusSink(nil) })
	x.emitStatus(EngineConnected, "[Xray] Connected")
	x.emitStatus(EngineError, startFailureText("Xray", &portInUseError{address: "127.0.0.1:1080"}))
	x.emitStatus(EngineError, startFailureText("Xray", errors.New("rejected bad-login")))
	x.emitStatus(EngineError, startFailureText("Xray", fmt.Errorf("bad-login: %w", errAdapterHeld)))
	x.emitEngineError("Xray", "invalid opts", errors.New("bad-login"))
	x.emitStatus(StatsError, "failed with bad-login")
	if !slices.Equal(got, want) {
		t.Fatalf("events = %q, want %q", got, want)
	}
}

// gateHook is the test's side of engineStartGate and engineStopGate. A stop
// or start a test left behind still reads the gate after the test is over, so
// the package variable is written once, before any test runs, and a test swaps
// only the hook under the lock.
type gateHook struct {
	mu sync.RWMutex
	fn func(engine string, generation int64)
}

func (h *gateHook) set(fn func(engine string, generation int64)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fn = fn
}

func (h *gateHook) call(engine string, generation int64) {
	h.mu.RLock()
	fn := h.fn
	h.mu.RUnlock()
	if fn != nil {
		fn(engine, generation)
	}
}

var startGates, stopGates gateHook

func init() {
	engineStartGate = startGates.call
	engineStopGate = stopGates.call
}

// holdStarts parks every start of engine before it takes coreMutex until the
// test lets the start of that session generation go.
func holdStarts(t *testing.T, engine string) (release func(mark int64)) {
	t.Helper()
	var mu sync.Mutex
	gates := map[int64]chan struct{}{}
	gate := func(mark int64) chan struct{} {
		mu.Lock()
		defer mu.Unlock()
		if gates[mark] == nil {
			gates[mark] = make(chan struct{})
		}
		return gates[mark]
	}
	startGates.set(func(e string, mark int64) {
		if e == engine {
			<-gate(mark)
		}
	})
	t.Cleanup(func() { startGates.set(nil) })
	return func(mark int64) { close(gate(mark)) }
}

func holdStops(t *testing.T, engine string) (release func()) {
	t.Helper()
	gate := make(chan struct{})
	stopGates.set(func(e string, _ int64) {
		if e == engine {
			<-gate
		}
	})
	t.Cleanup(func() { stopGates.set(nil) })
	return func() { close(gate) }
}

type lifecycleLog struct {
	mu    sync.Mutex
	codes []int32
	// Called after each lifecycle event is recorded, outside the lock; set
	// before the first event.
	onEvent func(code int32)
}

func recordLifecycle(t *testing.T) *lifecycleLog {
	t.Helper()
	l := &lifecycleLog{}
	setStatusSink(func(code int32, _ string) {
		if code >= EngineConnecting && code <= EngineStopRejectedNotRunning {
			l.mu.Lock()
			l.codes = append(l.codes, code)
			l.mu.Unlock()
			if l.onEvent != nil {
				l.onEvent(code)
			}
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	return l
}

func (l *lifecycleLog) snapshot() []int32 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]int32(nil), l.codes...)
}

func (l *lifecycleLog) count(code int32) int {
	n := 0
	for _, c := range l.snapshot() {
		if c == code {
			n++
		}
	}
	return n
}

func (l *lifecycleLog) waitFor(t *testing.T, code int32, n int) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); l.count(code) < n; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("lifecycle %v: want %d of %d", l.snapshot(), n, code)
		}
	}
}

// replayLog is what an attached client hears of sessions: the lifecycle events
// with their text, and each snapshot with its engine.
type replayLog struct {
	mu     sync.Mutex
	events []string
}

func recordReplay(t *testing.T) *replayLog {
	t.Helper()
	l := new(replayLog)
	setStatusSink(func(code int32, message string) {
		if code == SessionSnapshotEvent {
			var snapshot sessionSnapshot
			if err := json.Unmarshal([]byte(message), &snapshot); err != nil {
				t.Error(err)
			}
			message = snapshot.Engine
		} else if code < EngineConnecting || code > EngineStopRejectedNotRunning {
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.events = append(l.events, fmt.Sprintf("%d %s", code, message))
	})
	t.Cleanup(func() { setStatusSink(nil) })
	return l
}

// require waits for that many events and compares them.
func (l *replayLog) require(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		l.mu.Lock()
		got = slices.Clone(l.events)
		l.mu.Unlock()
		if len(got) >= len(want) {
			break
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the client heard %q, want %q", got, want)
	}
}

// A proxy session has no tunnel to change it under, and the tun2socks variant
// changes none.
func TestSessionMark_IsOfATunnelSession(t *testing.T) {
	for _, port := range []int{0, 1080} {
		t.Run(fmt.Sprintf("proxy port %d", port), func(t *testing.T) {
			x := new(CoreController)
			t.Cleanup(x.closeCurrent)
			var given []bool
			setStatusSink(func(code int32, raw string) {
				if code != SessionSnapshotEvent {
					return
				}
				var fields map[string]any
				if err := json.Unmarshal([]byte(raw), &fields); err != nil {
					t.Error(err)
				}
				_, marked := fields["swapOf"]
				given = append(given, marked)
			})
			t.Cleanup(func() { setStatusSink(nil) })
			s := x.standIn("xray", 0)
			s.opts.proxyPort = port
			x.finishStart(s, nil)
			x.replyAlreadyRunning(s, 0)
			x.replaySession()
			want := sessionSwapSupported && port == 0
			if !slices.Equal(given, []bool{want, want, want}) {
				t.Fatalf("marks given %v, want %v each time", given, want)
			}
		})
	}
}

// An isolate that is gone fails an event while another one registers: the event
// goes to the new port, and the registration stays.
func TestRegisterStatusPort_AFailedPostKeepsANewerRegistration(t *testing.T) {
	replaceController(t, nil)
	t.Cleanup(func() { RegisterStatusPort(0, nil) })
	var delivered []string
	var post func(port int64, code int32, message string) bool
	post = func(port int64, _ int32, message string) bool {
		if port == 1 {
			RegisterStatusPort(2, post)
			return false
		}
		delivered = append(delivered, fmt.Sprintf("%d %s", port, message))
		return true
	}
	RegisterStatusPort(1, post)
	postStatus(EngineError, "failed")
	postStatus(EngineConnecting, "connecting")
	if want := []string{"2 failed", "2 connecting"}; !slices.Equal(delivered, want) {
		t.Fatalf("delivered %q, want %q", delivered, want)
	}

	RegisterStatusPort(3, func(int64, int32, string) bool { return false })
	postStatus(EngineError, "failed")
	if statusCallbackRegistered.Load() {
		t.Fatal("a dead port stayed registered")
	}
}

// The service hands the core from one isolate to the next while events are on
// their way, and the isolate that heard them may go at any moment. Each switch
// asks for a replay, which is posted beside them.
func TestRegisterStatusPort_SwitchedWhileEventsArePosted(t *testing.T) {
	replaceController(t, new(CoreController))
	t.Cleanup(func() { RegisterStatusPort(0, nil) })
	const events = 2000
	var gone atomic.Int64
	var delivered [events]atomic.Int32
	var replays atomic.Int32
	post := func(port int64, code int32, message string) bool {
		if port <= gone.Load() {
			return false
		}
		if code == SessionSnapshotEvent {
			replays.Add(1)
		} else if event, err := strconv.Atoi(message); err == nil {
			delivered[event].Add(1)
		}
		return true
	}
	RegisterStatusPort(1, post)
	posted := make(chan struct{})
	go func() {
		defer close(posted)
		for event := range events {
			postStatus(EngineConnecting, strconv.Itoa(event))
		}
	}()
	registered := int32(1)
	for posting := true; posting; {
		registered++
		RegisterStatusPort(int64(registered), post)
		gone.Store(int64(registered) - 1)
		select {
		case <-posted:
			posting = false
		default:
		}
	}
	for event := range delivered {
		if n := delivered[event].Load(); n != 1 {
			t.Fatalf("event %d was delivered %d times", event, n)
		}
	}
	waitFor(t, "the replay of every switch", func() bool { return replays.Load() == registered })
}

// Isolates that initialize at the same time share one controller: a session
// started on a second one is nowhere to be found.
func TestInitialize_MakesOneController(t *testing.T) {
	replaceController(t, nil)
	output, flags := log.Writer(), log.Flags()
	t.Cleanup(func() {
		log.SetOutput(output)
		log.SetFlags(flags)
	})
	var got [8]*CoreController
	begin := make(chan struct{})
	var isolates sync.WaitGroup
	for i := range got {
		isolates.Go(func() {
			<-begin
			Initialize()
			got[i] = globalController.Load()
		})
	}
	close(begin)
	isolates.Wait()
	for _, controller := range got {
		if controller == nil || controller != got[0] {
			t.Fatalf("the isolates hold different controllers: %p and %p", controller, got[0])
		}
	}
}

// waitStartsGivenUp waits until want starts have returned for a stop that came
// before them.
func waitStartsGivenUp(t *testing.T, logs func() []capturedLog, want int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		givenUp := 0
		for _, l := range logs() {
			if strings.Contains(l.Message, "stopped before startup") {
				givenUp++
			}
		}
		if givenUp == want {
			return
		}
	}
	t.Fatalf("fewer than %d starts gave up", want)
}

// queuedStopScenario: connect, disconnect, connect, disconnect, each before
// the core gets to the last. The second disconnect lands after the first
// start gave up and while the second still waits, and must be taken; at the
// end nothing runs.
func queuedStopScenario(t *testing.T, x *CoreController, engine string, start func(EngineStartRequest) int32, stop func() int32, req EngineStartRequest) {
	t.Helper()
	logs := captureLogs(t, 1)
	release := holdStarts(t, engine)

	if res := start(req); res != glitchCoreResultSuccess {
		t.Fatalf("first start = %d", res)
	}
	if res := stop(); res != glitchCoreResultSuccess {
		t.Fatalf("stop during the first start = %d", res)
	}
	if res := start(req); res != glitchCoreResultSuccess {
		t.Fatalf("second start = %d", res)
	}
	release(0)
	waitStartsGivenUp(t, logs, 1)

	if res := stop(); res != glitchCoreResultSuccess {
		t.Fatalf("stop while the second start waits = %d, want it taken", res)
	}
	release(1)
	waitStartsGivenUp(t, logs, 2)
	waitStartsInFlight(t, x, engine, 0)

	if x.runs(engine) {
		t.Fatal("the engine runs after both starts were stopped")
	}
}

// stopDuringStartScenario: a disconnect lands while the start still waits for
// the core, takes it first and closes nothing; the start then gives up.
// Disconnected waits for that start to return, as the engine counts as running
// until then.
func stopDuringStartScenario(t *testing.T, x *CoreController, engine string, start func(EngineStartRequest) int32, stop, isRunning func() int32, req EngineStartRequest) {
	t.Helper()
	disconnected := make(chan struct{})
	var once sync.Once
	var runningAtDisconnect atomic.Int32
	setStatusSink(func(code int32, _ string) {
		if code == EngineDisconnected {
			runningAtDisconnect.Store(isRunning())
			once.Do(func() { close(disconnected) })
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	release := holdStarts(t, engine)

	if res := start(req); res != glitchCoreResultSuccess {
		t.Fatalf("start = %d", res)
	}
	if res := stop(); res != glitchCoreResultSuccess {
		t.Fatalf("stop during the start = %d", res)
	}
	select {
	case <-disconnected:
		t.Fatalf("disconnected reported while the start it ended is in flight (running = %v)", isRunning() == glitchCoreResultSuccess)
	case <-time.After(300 * time.Millisecond):
	}

	release(0)
	select {
	case <-disconnected:
	case <-time.After(10 * time.Second):
		t.Fatal("no disconnected after the start returned")
	}
	if runningAtDisconnect.Load() == glitchCoreResultSuccess {
		t.Fatal("the engine reads as running when disconnected is reported")
	}
	waitStartsInFlight(t, x, engine, 0)
}

// replaceScenario: connect A comes up, disconnect S is queued behind connect
// B, and B takes the lock first. B replaces A's instance instead of reporting
// connected on it, and S then leaves B's alone: B's runs, connected twice (A,
// then B, last), no disconnect after.
func replaceScenario(t *testing.T, x *CoreController, engine string, start func(EngineStartRequest) int32, stop func() int32, reqA, reqB EngineStartRequest) {
	t.Helper()
	life := recordLifecycle(t)
	releaseStart := holdStarts(t, engine)
	releaseStop := holdStops(t, engine)

	if res := start(reqA); res != glitchCoreResultSuccess {
		t.Fatalf("start A = %d", res)
	}
	releaseStart(0)
	life.waitFor(t, EngineConnected, 1)

	if res := stop(); res != glitchCoreResultSuccess {
		t.Fatalf("stop S = %d", res)
	}
	if res := start(reqB); res != glitchCoreResultSuccess {
		t.Fatalf("start B = %d", res)
	}
	releaseStart(1)
	life.waitFor(t, EngineConnected, 2)
	waitStartsInFlight(t, x, engine, 0)
	releaseStop()
	time.Sleep(200 * time.Millisecond)

	if !x.runsUnder(engine, 1) {
		t.Fatalf("running %v, want B's instance (generation 1)", x.runs(engine))
	}
	codes := life.snapshot()
	if life.count(EngineConnected) != 2 || codes[len(codes)-1] != EngineConnected {
		t.Fatalf("lifecycle %v: want A's and B's connected, B's last", codes)
	}
	if life.count(EngineDisconnected) != 0 {
		t.Fatalf("lifecycle %v: a disconnect reported over B's session", codes)
	}
}

func loopbackProxyPort(t *testing.T) (port, addr string) {
	t.Helper()
	p, err := loopbackport.Pick()
	if err != nil {
		t.Fatal(err)
	}
	port = strconv.Itoa(p)
	return port, net.JoinHostPort("127.0.0.1", port)
}

// The login of every proxy session the tests start.
const (
	proxyTestUser = "session-test-user"
	proxyTestPass = "session-test-pass"
)

// proxyAnswers reports whether a test's session serves addr. Only a session
// takes the login: a port one has let go of may be another process's by now,
// the packages' tests running side by side.
func proxyAnswers(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	login := append([]byte{1, byte(len(proxyTestUser))}, proxyTestUser...)
	login = append(append(login, byte(len(proxyTestPass))), proxyTestPass...)
	for _, step := range []struct{ request, reply []byte }{
		{[]byte{5, 1, 2}, []byte{5, 2}},
		{login, []byte{1, 0}},
	} {
		if _, err := conn.Write(step.request); err != nil {
			return false
		}
		reply := make([]byte, len(step.reply))
		if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, step.reply) {
			return false
		}
	}
	return true
}

// A start whose stop came in first ends the loops it armed, though the stop's
// own cleanup ran before them, and leaves the session that runs now alone.
func TestFinishStart_EndsTheLoopsOfAStaleStart(t *testing.T) {
	x := &CoreController{}
	t.Cleanup(x.stopStats)
	life := recordLifecycle(t)
	watched := func(engine string, mark int64) *engineSession {
		s := x.standIn(engine, mark)
		s.startLiveness(livenessParams{engine: engine, timings: livenessTimingsQuickAt(time.Hour), probe: func(context.Context) (time.Duration, error) { return 0, nil }})
		s.startSelectionWatch(serverinfo.Selection{}, func() int { return -1 })
		t.Cleanup(s.end)
		return s
	}
	loops := func(s *engineSession) bool {
		s.loopsMu.Lock()
		defer s.loopsMu.Unlock()
		return s.livenessQuit != nil || s.selWatchQuit != nil
	}
	stale := watched("xray", 0)
	x.sessionGen.Store(1)
	later := watched("mihomo", 1)

	x.finishStart(stale, nil)
	if loops(stale) || !stale.over.Load() {
		t.Error("the stale start's loops run on")
	}
	if !loops(later) || later.over.Load() {
		t.Error("the stale start ended the later session's loops")
	}
	if life.count(EngineConnected) != 0 {
		t.Error("the stale start reported Connected")
	}
}

// tunCopies stands in for the dup of a start's TUN copy: copy n of fd f is
// f+1000*n, and every close is recorded.
type tunCopies struct {
	mu     sync.Mutex
	dups   map[int]int
	closed []int
}

func standInTunCopies(t *testing.T) *tunCopies {
	t.Helper()
	c := &tunCopies{dups: map[int]int{}}
	prevDup, prevClose := dupRequestTun, closeRequestTun
	dupRequestTun = func(fd int) (int, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.dups[fd]++
		return fd + 1000*c.dups[fd], nil
	}
	closeRequestTun = func(fd int) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.closed = append(c.closed, fd)
	}
	t.Cleanup(func() { dupRequestTun, closeRequestTun = prevDup, prevClose })
	return c
}

func (c *tunCopies) snapshot() (dups map[int]int, closed []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	dups = map[int]int{}
	for k, v := range c.dups {
		dups[k] = v
	}
	return dups, append([]int(nil), c.closed...)
}

func waitStartsInFlight(t *testing.T, x *CoreController, engine string, want int) {
	t.Helper()
	count := func() (n int) {
		x.starts.mu.Lock()
		defer x.starts.mu.Unlock()
		for start, starts := range x.starts.inFlight {
			if start.engine == engine {
				n += starts
			}
		}
		return n
	}
	for deadline := time.Now().Add(5 * time.Second); count() != want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("starts in flight = %d, want %d", count(), want)
		}
	}
}

// logLines collects the standard logger's lines for the test.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, string(p))
	return len(p), nil
}

func (l *logLines) has(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

func (l *logLines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "")
}

func captureLogLines(t *testing.T) *logLines {
	t.Helper()
	l := &logLines{}
	prevOut := log.Writer()
	log.SetOutput(l)
	t.Cleanup(func() { log.SetOutput(prevOut) })
	return l
}

// waitStopWaiting waits until a stop that took the core has reached its wait
// for the starts it ended.
func waitStopWaiting(t *testing.T, x *CoreController) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		x.starts.mu.Lock()
		waiting := x.starts.returned != nil
		x.starts.mu.Unlock()
		if waiting {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the stop never reached its wait for the starts it ended")
		}
	}
}

const stopYieldedLog = "not reporting disconnected"

// waitStopYielded waits until the stop either reported Disconnected or left
// it to a later start, and says which.
func waitStopYielded(t *testing.T, logs *logLines, life *lifecycleLog) (reported bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if logs.has(stopYieldedLog) {
			return false
		}
		if life.count(EngineDisconnected) > 0 {
			return true
		}
	}
	t.Fatal("the stop neither reported Disconnected nor left it to a later start")
	return false
}

// laterStartScenario: connect A waits for the core, disconnect S takes it and
// waits for A, and connect B, requested after S on the same or the other
// engine, comes up first. Disconnected is then B's to be spared: it would
// land after B's Connected and read as B's session ending.
func laterStartScenario(t *testing.T, x *CoreController, engine string, startA func(EngineStartRequest) int32, stop func() int32, startB func(EngineStartRequest) int32, bRuns func() bool, reqA, reqB EngineStartRequest) {
	t.Helper()
	life := recordLifecycle(t)
	logs := captureLogLines(t)
	release := holdStarts(t, engine)

	if res := startA(reqA); res != glitchCoreResultSuccess {
		t.Fatalf("start A = %d", res)
	}
	if res := stop(); res != glitchCoreResultSuccess {
		t.Fatalf("stop S = %d", res)
	}
	waitStopWaiting(t, x)
	if res := startB(reqB); res != glitchCoreResultSuccess {
		t.Fatalf("start B = %d", res)
	}
	release(1)
	life.waitFor(t, EngineConnected, 1)
	release(0)
	if waitStopYielded(t, logs, life) {
		t.Fatalf("lifecycle %v: Disconnected after B's Connected while B runs = %v", life.snapshot(), bRuns())
	}
	waitStartsInFlight(t, x, engine, 0)
	if !bRuns() {
		t.Fatal("B's engine does not run")
	}
}

// stopNotWaitingForLaterStartScenario: the stop waits for the starts it ended
// and for no other. B, requested after it, stays parked at its gate while the
// stop settles.
func stopNotWaitingForLaterStartScenario(t *testing.T, x *CoreController, engine string, start func(EngineStartRequest) int32, stop func() int32, reqA, reqB EngineStartRequest) {
	t.Helper()
	life := recordLifecycle(t)
	logs := captureLogLines(t)
	release := holdStarts(t, engine)

	if res := start(reqA); res != glitchCoreResultSuccess {
		t.Fatalf("start A = %d", res)
	}
	if res := stop(); res != glitchCoreResultSuccess {
		t.Fatalf("stop S = %d", res)
	}
	waitStopWaiting(t, x)
	if res := start(reqB); res != glitchCoreResultSuccess {
		t.Fatalf("start B = %d", res)
	}
	release(0)
	if waitStopYielded(t, logs, life) {
		t.Fatalf("lifecycle %v: Disconnected while B, begun after the stop, is in flight", life.snapshot())
	}
	release(1)
	waitStartsInFlight(t, x, engine, 0)
}

// connectingAnnouncedAfterTheStartIsCountedScenario: connect A waits for the
// core, disconnect S waits for A, and A returns as connect B announces
// Connecting. The stop settles then, and it has to find B counted:
// otherwise it reports Disconnected, then B reports Connected.
func connectingAnnouncedAfterTheStartIsCountedScenario(t *testing.T, x *CoreController, engine string, start func(EngineStartRequest) int32, stop func() int32, reqA, reqB EngineStartRequest) {
	t.Helper()
	life := recordLifecycle(t)
	logs := captureLogLines(t)
	release := holdStarts(t, engine)

	if res := start(reqA); res != glitchCoreResultSuccess {
		t.Fatalf("start A = %d", res)
	}
	if res := stop(); res != glitchCoreResultSuccess {
		t.Fatalf("stop S = %d", res)
	}
	waitStopWaiting(t, x)

	life.onEvent = func(code int32) {
		if code == EngineConnecting {
			release(0)
		}
	}
	if res := start(reqB); res != glitchCoreResultSuccess {
		t.Fatalf("start B = %d", res)
	}
	waitStopYielded(t, logs, life)
	release(1)
	life.waitFor(t, EngineConnected, 1)
	waitStartsInFlight(t, x, engine, 0)
	if life.count(EngineDisconnected) != 0 {
		t.Fatalf("lifecycle %v: Disconnected over B's session", life.snapshot())
	}
}

// A stop from another thread takes turn as soon as the start is counted.
func TestStart_AnnouncesConnectingBeforeAStopCanTakeIt(t *testing.T) {
	x := new(CoreController)
	life := recordLifecycle(t)
	life.onEvent = func(code int32) {
		if code == EngineConnecting && x.turn.TryLock() {
			x.turn.Unlock()
			t.Error("a stop could report before the start said connecting")
		}
	}
	links := func(string) ([]string, error) { return nil, nil }
	launch := func(*engineSession, *tunCopy) error { return errors.New("test failed start") }
	if got := x.startSession("xray", EngineStartRequest{}, links, launch); got != glitchCoreResultSuccess {
		t.Fatalf("start = %d", got)
	}
	waitStartsInFlight(t, x, "xray", 0)
	if got := life.snapshot(); !slices.Equal(got, []int32{EngineConnecting, EngineError}) {
		t.Fatalf("lifecycle %v, want connecting and the error", got)
	}
}

// A start that read its config while another brought the session up is answered
// as already running: Connecting would be the last word on a session that is up.
func TestStartSession_BehindAStartThatCameUp(t *testing.T) {
	x := new(CoreController)
	t.Cleanup(x.closeCurrent)
	life := recordLifecycle(t)
	launch := func(s *engineSession, _ *tunCopy) error {
		s.run = idleRun{}
		x.current.Store(s)
		return nil
	}
	first := func(string) ([]string, error) { return nil, nil }
	behind := func(string) ([]string, error) {
		if x.current.Load() == nil {
			if got := x.startSession("xray", EngineStartRequest{}, first, launch); got != glitchCoreResultSuccess {
				t.Errorf("first start = %d", got)
			}
			life.waitFor(t, EngineConnected, 1)
		}
		return nil, nil
	}
	if got := x.startSession("xray", EngineStartRequest{}, behind, launch); got != glitchCoreResultSuccess {
		t.Fatalf("second start = %d", got)
	}
	want := []int32{EngineConnecting, EngineConnected, EngineAlreadyRunning, EngineConnected}
	if got := life.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("lifecycle %v, want %v", got, want)
	}
}

func TestStartFailureText_PortInUse(t *testing.T) {
	err := fmt.Errorf("wrapped: %w", &portInUseError{address: "127.0.0.1:10808"})
	if got, want := startFailureText("Xray", err), "[Xray] Port in use: 127.0.0.1:10808"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
