package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// engineStarts are the starts between their request and the return of their
// goroutine. With them every engine's start and stop keep the same rules:
//
//   - from a start's request until its goroutine ends the engine counts as
//     running, so a stop in that time is taken rather than refused;
//   - a start reports "already running" only for an instance of the current
//     generation, and replaces, under coreMutex, one an earlier one left;
//   - a stop leaves an instance started under a generation as new as its own:
//     a start queued behind it brought that one up;
//   - a stop reports Disconnected only once the starts it ended have returned,
//     since until then the engine still counts as running, and not at all when
//     a later start owns an engine by then: that start reports for it;
//   - a start for a newer session of the platform ends the starts in flight for
//     an older one as a stop does, and one for an older session is not run.
//     Nothing is said of either: a client could not tell whose event it is.
type engineStarts struct {
	// A leaf lock, never held across a call.
	mu sync.Mutex
	// Counted by the engine and the generation each began under.
	inFlight map[engineStart]int
	// Closed and dropped when a start returns, to wake a stop waiting for it.
	returned chan struct{}
}

type engineStart struct {
	engine          string
	mark            int64
	geoAssetsDir    string
	platformSession int64
}

// errStopSuperseded: the instance running was started after the stop was
// asked for, by a start queued behind it; the stop leaves it to that session.
var errStopSuperseded = errors.New("a later start owns the engine")

// errSessionRuns: a session of the current generation came up since the request
// was read.
var errSessionRuns = errors.New("a session is already running")

// errEngineConflict ends a start that found the other engine running; the
// start has said so already.
var errEngineConflict = errors.New("another engine is already running")

type pingsEnd struct {
	context.Context
	end context.CancelFunc
}

// untilNextStart is done, and replaced, as a session starts or changes. A ping
// under way would go on into the new tunnel, or greet a server with its key.
var untilNextStart atomic.Pointer[pingsEnd]

func init() { endPings() }

func endPings() {
	ctx, end := context.WithCancel(context.Background())
	if last := untilNextStart.Swap(&pingsEnd{ctx, end}); last != nil {
		last.end()
	}
}

func (s *engineStarts) begin(start engineStart) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight == nil {
		s.inFlight = map[engineStart]int{}
	}
	s.inFlight[start]++
}

func (s *engineStarts) end(start engineStart) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight[start]--; s.inFlight[start] == 0 {
		delete(s.inFlight, start)
	}
	if s.returned != nil {
		close(s.returned)
		s.returned = nil
	}
}

// any reports whether a start that matches is in flight.
func (s *engineStarts) any(matches func(engineStart) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.anyLocked(matches)
}

func (s *engineStarts) anyLocked(matches func(engineStart) bool) bool {
	for start := range s.inFlight {
		if matches(start) {
			return true
		}
	}
	return false
}

// underWay reports whether an engine's start has not returned yet, one that was
// stopped or has reported its failure included. A change of session is none.
func (s *engineStarts) underWay() bool {
	return s.any(func(start engineStart) bool { return start.engine != "" })
}

// startingUnder names an engine whose start under the generation is in flight.
// A change of session names none.
func (s *engineStarts) startingUnder(mark int64) (engine string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for start := range s.inFlight {
		if start.mark == mark && start.engine != "" {
			return start.engine, true
		}
	}
	return "", false
}

// awaitBefore returns once every start that began under a generation before
// stopGen has returned. Such a start ended with the generation and gives up as
// soon as it gets coreMutex, which a later start may hold first.
func (s *engineStarts) awaitBefore(stopGen int64) {
	for {
		s.mu.Lock()
		if !s.anyLocked(func(start engineStart) bool { return start.mark < stopGen }) {
			s.mu.Unlock()
			return
		}
		if s.returned == nil {
			s.returned = make(chan struct{})
		}
		returned := s.returned
		s.mu.Unlock()
		<-returned
	}
}

// runs: the engine's instance is up.
func (x *CoreController) runs(engine string) bool {
	s := x.current.Load()
	return s != nil && s.engine == engine
}

// engaged: running or starting, read without coreMutex, which a start or a
// stop holds for its whole run; callers reach it from a UI thread.
func (x *CoreController) engaged(engine string) bool {
	return x.runs(engine) || x.starts.any(func(start engineStart) bool { return start.engine == engine })
}

// beginStart counts a start from its request and copies the platform TUN fd
// there, in the FFI call: by the time the start gets coreMutex the caller may
// have closed that fd and its number gone to something else. done closes the
// copy unless the engine took it, and ends the count, when the start's
// goroutine returns. Connecting goes out with the count, so that a stop's
// Disconnecting cannot get in front of it. errSessionRuns when a start brought
// its session up meanwhile: Connecting would then come after its Connected.
// errSessionEnded when the platform has moved on from the start's session.
func (x *CoreController) beginStart(start engineStart, tunFd int) (mark int64, tun *tunCopy, done func(), err error) {
	if tun, err = copyRequestTun(tunFd); err != nil {
		return 0, nil, nil, err
	}
	x.turn.Lock()
	older, newer := x.comparePlatformSession(start.platformSession)
	s := x.current.Load()
	runs := s != nil && s.mark == x.sessionGen.Load() && (!newer || x.connected(s))
	if older || runs {
		x.turn.Unlock()
		tun.release()
		if older {
			return 0, nil, nil, errSessionEnded
		}
		return 0, nil, nil, errSessionRuns
	}
	if _, starting := x.starts.startingUnder(x.sessionGen.Load()); newer && starting {
		x.endCurrentSession()
	}
	x.platformSession = start.platformSession
	// Keep a terminal failure replayable until a fresh start is accepted.
	// Even a start that fails before Connected must report its own outcome.
	if x.current.Load() == nil && x.lastSwap != nil {
		x.clearSessionChanges()
	}
	mark = x.sessionGen.Load()
	start.mark = mark
	x.starts.begin(start)
	x.emitStatus(EngineConnecting, fmt.Sprintf("[%s] Connecting", engineDisplayName(start.engine)))
	x.turn.Unlock()
	noteReplaceStart(mark)
	endFetchPass()
	endPings()
	return mark, tun, func() {
		tun.release()
		x.turn.Lock()
		defer x.turn.Unlock()
		x.starts.end(start)
		x.settle()
	}, nil
}

// comparePlatformSession says whether the session is older or newer than the
// newest accepted. One without a name is neither. Caller holds turn.
func (x *CoreController) comparePlatformSession(session int64) (older, newer bool) {
	return session != 0 && session < x.platformSession, session > x.platformSession
}

// refuseStart answers a start that is not to be run and says why, unless the
// platform has moved on from its session.
func (x *CoreController) refuseStart(session int64, say func()) int32 {
	x.turn.Lock()
	defer x.turn.Unlock()
	if older, _ := x.comparePlatformSession(session); older {
		return glitchCoreResultSuccess
	}
	say()
	return glitchCoreResultError
}

// The dup and close of a start's TUN copy; tests stand in for them, as a dup
// is no copy on Windows.
var (
	dupRequestTun   = dupTunFd
	closeRequestTun = closeTunFd
)

// tunCopy is a start's own copy of the platform TUN fd (fd < 0: none asked
// for). The engine takes it where something else comes to own it.
type tunCopy struct{ fd int }

func copyRequestTun(fd int) (*tunCopy, error) {
	if fd <= 0 {
		return &tunCopy{fd: -1}, nil
	}
	dup, err := dupRequestTun(fd)
	if err != nil {
		return nil, fmt.Errorf("dup TUN fd: %w", err)
	}
	log.Printf("[Generic] dup'd TUN fd %d -> %d", fd, dup)
	return &tunCopy{fd: dup}, nil
}

// take hands the copy over: from here its new owner closes it.
func (t *tunCopy) take() int {
	fd := t.fd
	t.fd = -1
	return fd
}

func (t *tunCopy) release() {
	if t.fd >= 0 {
		closeRequestTun(t.take())
	}
}

// engineStartGate and engineStopGate run before a start or a stop takes
// coreMutex; tests hold them there to order them against each other.
var (
	engineStartGate = func(engine string, mark int64) {}
	engineStopGate  = func(engine string, stopGen int64) {}
)

// watch installs the engine before finishStart publishes Connected. A parked
// session keeps its original start until the change settles. Caller holds turn.
func (x *CoreController) connected(s *engineSession) bool {
	return s != nil && s.mark == x.sessionGen.Load() && s.connectedAtUnixMs.Load() != 0
}

// replyAlreadyRunning answers a start of the session already running, which is
// the start's platform session from here, unless that is an older one.
func (x *CoreController) replyAlreadyRunning(s *engineSession, session int64) int32 {
	x.turn.Lock()
	defer x.turn.Unlock()
	if older, _ := x.comparePlatformSession(session); older {
		return glitchCoreResultSuccess
	}
	if x.current.Load() != s || x.sessionGen.Load() != s.mark ||
		x.change != nil && x.change.closing != nil {
		return glitchCoreResultError
	}
	x.platformSession = session
	endReplaceHold("the session is up already")
	endFetchPass()
	if !x.connected(s) {
		return glitchCoreResultSuccess
	}
	label := engineDisplayName(s.engine)
	x.emitStatus(EngineAlreadyRunning, fmt.Sprintf("[%s] Already running", label))
	x.startStats(time.Second)
	x.emitStatus(EngineConnected, fmt.Sprintf("[%s] Connected (already running)", label))
	x.reemitSessionState(s)
	x.emitSessionSnapshot(s.engine)
	return glitchCoreResultSuccess
}

// startSession is every engine's start handler. links reads the request's
// config, and launch is the engine's own start (runStart).
func (x *CoreController) startSession(engine string, request EngineStartRequest, links func(config string) ([]string, error), launch func(s *engineSession, tun *tunCopy) error) int32 {
	label := engineDisplayName(engine)
	session := platformSessionOf(request)
	current := x.current.Load()
	x.turn.Lock()
	_, newer := x.comparePlatformSession(session)
	x.turn.Unlock()
	if newer && current != nil && !x.connected(current) {
		current = nil // Still starting, or ended: this start takes its place.
	}
	if current != nil && current.engine != engine {
		return x.refuseStart(session, func() {
			x.emitStatus(EngineConflictOtherCore, fmt.Sprintf("[%s] Start rejected: another engine is running", label))
		})
	}
	o, err := optsFromRequest(request, engine)
	if err != nil {
		return x.refuseStart(session, func() { x.emitEngineError(label, "invalid opts", err) })
	}
	if current != nil && current.mark == x.sessionGen.Load() {
		if o.proxyPort <= 0 {
			if err := noteTrafficBlockTunnel(); err != nil {
				return x.refuseStart(session, func() { x.emitEngineError(label, "traffic block", err) })
			}
		}
		return x.replyAlreadyRunning(current, session)
	}
	s := &engineSession{x: x, engine: engine, opts: o, platformTun: request.TunFD > 0}
	if s.links, err = links(request.Config); err != nil {
		return x.refuseStart(session, func() { x.emitEngineError(label, "invalid config", err) })
	}
	mark, tun, done, err := x.beginStart(engineStart{engine: engine, geoAssetsDir: o.geoAssetsDir, platformSession: session}, request.TunFD)
	if errors.Is(err, errSessionRuns) {
		return x.startSession(engine, request, links, launch)
	}
	if errors.Is(err, errSessionEnded) {
		return glitchCoreResultSuccess
	}
	if err != nil {
		return x.refuseStart(session, func() { x.emitStatus(EngineError, startFailureText(label, err)) })
	}
	s.mark = mark
	go func() {
		defer done()
		awaitTunnelPings()
		x.finishStart(s, x.runStart(s, func() error { return launch(s, tun) }))
	}()
	return glitchCoreResultSuccess
}

// runStart is the body of every engine's start: launch brings the session's
// engine up, with the tunnel that feeds it, or leaves nothing of either.
func (x *CoreController) runStart(s *engineSession, launch func() error) (err error) {
	engineStartGate(s.engine, s.mark)
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	if already, err := x.prepareStartLocked(s); err != nil || already {
		return err
	}
	x.beginProxySession(s.opts)
	defer func() { x.reportFailedStart(s, err) }()
	if err := s.refuseOwnListenerAsServer(); err != nil {
		return err
	}
	return launch()
}

// prepareStartLocked opens a session's start under coreMutex. errSessionEnded
// when a stop or a newer session came in before the start took the lock;
// already when the generation's own instance runs; an instance an earlier one
// left is stopped with its loops, or this session would report connected on its
// TUN. The other engine's is stopped only for a session the platform names.
func (x *CoreController) prepareStartLocked(s *engineSession) (already bool, err error) {
	if x.sessionGen.Load() != s.mark {
		return false, errSessionEnded
	}
	if left := x.current.Load(); left != nil {
		if left.engine != s.engine && (left.mark == s.mark || s.opts.platformSession == 0) {
			x.refuseStart(s.opts.platformSession, func() {
				x.emitStatus(EngineConflictOtherCore, fmt.Sprintf("[%s] Start rejected: another engine is running", engineDisplayName(s.engine)))
			})
			return false, errEngineConflict
		}
		if left.mark == s.mark {
			return true, nil
		}
		log.Println("[Generic] replacing the instance of an ended session")
		x.closeCurrentLocked()
	}
	InvalidateOwnTraffic()
	return false, nil
}

// sessionWatches is what the core keeps beside a session's engine.
type sessionWatches struct {
	// selectServer names the server in use, and goes on following it.
	selectServer func()
	echo         ipResolveConfig
	link         livenessParams
}

// watch makes the session the controller's current one and begins what the
// core keeps beside its engine. The exit echo is armed before the liveness loop
// starts: a link-up that comes first finds nothing armed and is dropped, and
// the session never gets an IPEvent. One already overtaken is closed here
// instead: nobody else knows of it.
func (x *CoreController) watch(s *engineSession, w sessionWatches) {
	if s.overtaken() {
		x.closeTunnelLayer()
		s.run.close()
		x.endProxySession()
		return
	}
	x.current.Store(s)
	if x.sessionGen.Load() != s.mark {
		s.setOver()
	}
	w.selectServer()
	s.configureIPResolve(w.echo)
	s.startLiveness(w.link)
}

// closeCurrentLocked is the second half of the current session's end: its
// tunnel, then its engine. The caller holds coreMutex.
func (x *CoreController) closeCurrentLocked() {
	x.closePendingChange()
	s := x.current.Load()
	if s == nil {
		return
	}
	s.endOnTunnel()
	x.closeTunnelLayer()
	if s.parkedTraffic.Load() == nil {
		s.run.close()
	}
	x.current.Store(nil)
	log.Printf("[%s] stopped", engineDisplayName(s.engine))
}

// closeTunnelLayer closes whatever feeds the engine, in either variant.
func (x *CoreController) closeTunnelLayer() {
	x.stopTun2socks()
	x.closeTunnel()
}

func startFailureText(label string, err error) string {
	if errors.Is(err, errAdapterHeld) {
		return fmt.Sprintf("[%s] Adapter held: %s", label, logfmt.Scrub(err.Error()))
	}
	var taken *portInUseError
	if errors.As(err, &taken) {
		return fmt.Sprintf("[%s] Port in use: %s", label, taken.address)
	}
	return fmt.Sprintf("[%s] Failed to start: %s", label, logfmt.Scrub(err.Error()))
}

// A failed start finishes reporting under coreMutex before another start can
// take over its redaction and session state.
func (x *CoreController) reportFailedStart(s *engineSession, err error) {
	if err == nil {
		return
	}
	message := startFailureText(engineDisplayName(s.engine), err)
	logfmt.Errorf("%s", message)
	x.turn.Lock()
	if x.sessionGen.CompareAndSwap(s.mark, s.mark+1) {
		InvalidateOwnTraffic()
		x.emitStatus(EngineError, message)
		x.emitOwedEnd()
	}
	x.turn.Unlock()
	x.endProxySession()
}

// finishStart is the tail of every engine's start goroutine. A hold between
// sessions ends here, where the TUN layer stands with its addresses and routes
// and the engine reads from it.
func (x *CoreController) finishStart(s *engineSession, err error) {
	label := engineDisplayName(s.engine)
	if err != nil {
		finishReplaceStart(s.mark, "the start did not come up")
		if errors.Is(err, errSessionEnded) {
			log.Printf("[%s] stopped before startup; not starting", label)
		}
		return
	}
	finishReplaceStart(s.mark, "the start finished")
	if x.current.Load() == s {
		s.endOlderConnections()
	}
	x.turn.Lock()
	defer x.turn.Unlock()
	if x.sessionGen.Load() != s.mark {
		// The stop can have run before the start armed the session's loops.
		s.end()
		log.Printf("[%s] stopped during startup; not publishing connected state", label)
		return
	}
	if x.current.Load() != s {
		return
	}
	x.clearSessionChanges()
	s.connectedAtUnixMs.Store(time.Now().UnixMilli())
	x.startStats(time.Second)
	x.emitStatus(EngineConnected, fmt.Sprintf("[%s] Connected", label))
	if x.snapshotPending {
		x.reemitSessionState(s)
	}
	x.emitSessionSnapshot(s.engine)
}

// stopSession is every engine's stop handler.
func (x *CoreController) stopSession(engine string) int32 {
	noteReplaceStop()
	x.turn.Lock()
	defer x.turn.Unlock()
	return x.stopSessionLocked(engine)
}

// stopPlatformSession stops whatever starts or runs. It compares under turn,
// where a start is accepted, so no later session comes between the comparison
// and the stop. Only Android names its sessions, so this stop counts for no
// hold and goes to no service.
func (x *CoreController) stopPlatformSession(platformSession int64) int32 {
	x.turn.Lock()
	defer x.turn.Unlock()
	if platformSession == 0 || x.platformSession != platformSession {
		return glitchCoreResultError
	}
	if engine, starting := x.starts.startingUnder(x.sessionGen.Load()); starting {
		return x.stopSessionLocked(engine)
	}
	// A session that is closing stays current until it has closed.
	if s := x.current.Load(); s != nil && s.mark == x.sessionGen.Load() {
		return x.stopSessionLocked(s.engine)
	}
	if x.stopping > 0 {
		return glitchCoreResultSuccess
	}
	return glitchCoreResultError
}

func (x *CoreController) stopSessionLocked(engine string) int32 {
	label := engineDisplayName(engine)
	current := x.current.Load()
	changing := x.change != nil
	// Either engine of a change is the session's, for a caller that has not
	// heard how it went.
	if current != nil && (changing || current.tookOver) {
		engine, label = current.engine, engineDisplayName(current.engine)
	}
	if !x.engaged(engine) {
		x.emitStatus(EngineStopRejectedNotRunning, fmt.Sprintf("[%s] Stop rejected: not running", label))
		return glitchCoreResultError
	}
	x.clearSessionChanges()
	x.stopStats()
	x.stopping++
	x.stoppingLabel = label
	stopGen := x.endCurrentSession()
	x.emitStatus(EngineDisconnecting, fmt.Sprintf("[%s] Disconnecting", label))
	go func() {
		if err := x.closeSessionBefore(engine, stopGen); errors.Is(err, errStopSuperseded) {
			log.Printf("[%s] a start after this stop owns the engine; leaving it", label)
			x.turn.Lock()
			x.stopSettled()
			x.turn.Unlock()
			return
		}
		x.starts.awaitBefore(stopGen)
		if changing {
			finishReplaceStart(current.mark, "the change of session stopped")
		}
		x.reportDisconnected(label, stopGen)
	}()
	return glitchCoreResultSuccess
}

// reportDisconnected emits Disconnected unless a start after the stop owns an
// engine, which is then to report for it. The event goes out under coreMutex,
// so that start's Connected cannot get in front of it.
func (x *CoreController) reportDisconnected(label string, stopGen int64) {
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	x.turn.Lock()
	defer x.turn.Unlock()
	defer x.stopSettled()
	later := x.current.Load()
	if later != nil && later.mark >= stopGen || x.starts.any(func(start engineStart) bool { return start.mark >= stopGen }) {
		log.Printf("[%s] a start after this stop owns an engine; not reporting disconnected", label)
		return
	}
	text := fmt.Sprintf("[%s] Disconnected", label)
	if x.tunStillOpen() {
		text += ": TUN still open"
	}
	x.emitStatus(EngineDisconnected, text)
	x.emitOwedEnd()
}

// stopSettled ends the count of a stop. Caller holds turn.
func (x *CoreController) stopSettled() {
	x.stopping--
	x.settle()
}

// settle runs as each start and each stop ends. Caller holds turn.
func (x *CoreController) settle() {
	if x.stopping != 0 || x.losingTunnel || x.current.Load() != nil {
		return
	}
	// The snapshot a replay is still owed: a stop leaves its end to a later
	// start, and that start can have failed before the replay came, or have
	// found another engine.
	if _, starting := x.starts.startingUnder(x.sessionGen.Load()); !starting {
		x.emitOwedEnd()
	}
	if !x.starts.underWay() && platformSessionOver != nil && x.platformSession != 0 {
		platformSessionOver(x.platformSession)
	}
}

// platformSessionOver tells the platform that a session of its own is over,
// whether or not a client hears the core; it can be told so twice. Android's
// JNI bridge installs it at library initialization. It runs under turn, so it
// must return at once and call nothing of the core.
var platformSessionOver func(session int64)

// tunStillOpen: a stop gave up waiting for the tunnel to close, so a reader
// of the platform's TUN can be left. The caller holds coreMutex.
func (x *CoreController) tunStillOpen() bool {
	if x.tunClosed == nil {
		return false
	}
	select {
	case <-x.tunClosed:
		return false
	default:
		return true
	}
}

// closeSessionBefore closes, under coreMutex, the session a start before
// stopGen brought up.
func (x *CoreController) closeSessionBefore(engine string, stopGen int64) error {
	engineStopGate(engine, stopGen)
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	s := x.current.Load()
	if s == nil {
		return nil
	}
	if s.mark >= stopGen {
		return errStopSuperseded
	}
	x.closeCurrentLocked()
	x.endProxySession()
	return nil
}
