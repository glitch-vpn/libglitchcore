package core

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// engineSession is one run of an engine: what it was started from, the engine as it
// runs, and all that the core watches and counts for it. Nothing in it is
// shared with another session. The controller's current one is the one a
// client is told about and whose numbers it reads.
type engineSession struct {
	x      *CoreController
	engine string
	// mark is the generation (sessionGen) the session was started under.
	mark        int64
	links       []string
	opts        engineOpts
	run         engineRun
	platformTun bool
	// tookOver: the session took the place of a running one. A stop that names
	// the other engine was asked by a caller not told yet, and means this one.
	tookOver bool
	// over is set as the session's end begins: it dials nothing from then on,
	// though its engine is closed later.
	over atomic.Bool
	// A change freezes the old counters before closing its engine. A rollback
	// adds them to the counters of the restarted engine.
	parkedTraffic atomic.Pointer[sessionTraffic]
	priorTraffic  sessionTraffic

	connectedAtUnixMs atomic.Int64
	// linkState holds a liveness.State.
	linkState   atomic.Int32
	linkProbeMs atomic.Int64
	names       serverNames
	// Last ServerEvent/IPEvent payloads, replayed to reattaching clients
	// (atomic.Value of string; "" = none).
	serverSelJSON atomic.Value
	ipStateJSON   atomic.Value

	// loopsMu guards the quit/done pointers of the loops (liveness, selection
	// watch). Held only across the pointer swap - never while waiting on done,
	// or a loop that needs coreMutex would deadlock a stop.
	loopsMu       sync.Mutex
	livenessQuit  chan struct{}
	livenessDone  chan struct{}
	livenessReset chan struct{}
	selWatchQuit  chan struct{}
	selWatchDone  chan struct{}

	// exitIPv6 is what the session's echo found out about the exit's IPv6.
	exitIPv6 atomic.Int32
	// exitIPv6Deadline ends a pending exitIPv6; guarded by ipFetchMu.
	exitIPv6Deadline *time.Timer
	// exitPerConnection: the session's servers are picked for each connection,
	// so no echo speaks for the exit of the next flow.
	exitPerConnection atomic.Bool
	// atomic.Value of ipResolveConfig; ipGen invalidates in-flight fetches when
	// the exit changes or the session ends.
	ipResolve    atomic.Value
	ipGen        atomic.Int64
	ipFetchMu    sync.Mutex
	ipFetchBusy  bool
	ipFetchAgain bool
	// ipResolveCancel ends the context of the echoes. ipFetchWG counts the
	// goroutines that run them. Both guarded by ipFetchMu.
	ipResolveCancel context.CancelFunc
	ipFetchWG       sync.WaitGroup
}

type sessionTraffic struct{ rx, tx uint64 }

func (s *engineSession) traffic() (rx, tx uint64) {
	if parked := s.parkedTraffic.Load(); parked != nil {
		return parked.rx, parked.tx
	}
	rx, tx = s.run.traffic()
	return rx + s.priorTraffic.rx, tx + s.priorTraffic.tx
}

// engineRun is the engine of one session: its instance, its sockets and the
// flows it carries.
type engineRun interface {
	// traffic is what the session's servers carried since it started, read by
	// other goroutines while the engine runs.
	traffic() (rx, tx uint64)
	// close ends the engine and every flow it carries. Its tunnel stops
	// feeding it first.
	close()
}

// emit is emitStatus for the session the client is told about; another one is
// silent.
func (s *engineSession) emit(code int32, message string) {
	if s.x.current.Load() == s && !s.overtaken() {
		s.x.emitStatus(code, message)
	}
}

// overtaken: a stop or a newer session ended this one, which the platform
// named. Its engine can still be on its way up or down.
func (s *engineSession) overtaken() bool {
	return s.opts.platformSession != 0 && s.mark != s.x.sessionGen.Load()
}

// setOver also ends the inspector's recording of the session: what is still on
// its way to the listener would be read against the next one.
func (s *engineSession) setOver() {
	s.names.close()
	if !s.over.Swap(true) {
		connInspectEnabled.sessionEnded()
	}
}

// prepare is told as the session's servers are looked for, and done when they
// are. A stop that came before it ends the lookups as one that comes later does.
func (s *engineSession) prepare() (done func()) {
	if s.x == nil {
		return func() {}
	}
	s.x.preparing.Store(s)
	if s.mark != 0 && s.x.sessionGen.Load() != s.mark {
		s.names.close()
	}
	return func() { s.x.preparing.CompareAndSwap(s, nil) }
}

func (x *CoreController) giveUpPreparing() {
	if s := x.preparing.Load(); s != nil {
		s.names.close()
	}
}

// end is the first half of a session's end: no dial of its own and no loop
// outlives it. Its engine runs on until the second half closes it.
func (s *engineSession) end() {
	s.setOver()
	s.stopLiveness()
	s.stopSelectionWatch()
	s.stopIPResolve()
	s.serverSelJSON.Store("")
	s.connectedAtUnixMs.Store(0)
}
