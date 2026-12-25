package core

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"regexp"
	"runtime"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// sessionSwapOption asks EngineStart to put the session in the place of the
// running one, whose tunnel stands through it.
const sessionSwapOption = "swap"
const sessionSwapIDOption = "swapId"

// sessionSwapOfOption names the session to change by its mark (sessionMark).
// A change with it is made of that session alone and never takes the place of
// another change.
const sessionSwapOfOption = "swapOf"

// sessionSwapMayLackOption is for a change nobody asked for, which must not cost
// the user a rule: the geo lists the new session may go without, by
// routing.GeoListName and with commas between them. Where it would go without
// another one the change fails and the running session is not touched. Only the
// client knows which list of a new file is one that is out already.
const sessionSwapMayLackOption = "swapMayLack"

var validSwapID = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")

func sessionSwapAsked(request EngineStartRequest) bool {
	return boolOpt(request.Opts[sessionSwapOption])
}

// What became of a change, the payload of SessionSwapEvent. Each change that
// was begun is ended by one switched or one failed, before the next begins; a
// stop ends it with the session and says nothing of it.
const (
	swapSwitching = "switching"
	swapSwitched  = "switched"
	swapFailed    = "failed"

	// swapFailedStart: the new session did not start; text says why.
	swapFailedStart = "start"
	// swapFailedRules: refused by sessionSwapMayLackOption.
	swapFailedRules     = "rules"
	swapFailedRestore   = "restore"
	swapFailedInterface = "interface"
	// swapSuperseded: another change was asked for.
	swapSuperseded = "superseded"
)

type sessionSwapEvent struct {
	ID       string `json:"id"`
	Instance string `json:"instance"`
	Revision uint64 `json:"revision"`
	Phase    string `json:"phase"`
	Engine   string `json:"engine"`
	From     string `json:"from"`
	Reason   string `json:"reason,omitempty"`
	Text     string `json:"text,omitempty"`
	SwapOf   string `json:"swapOf,omitempty"`
}

// sessionChange is one request to change the session, from then until it is
// carried out, fails, or another or a stop takes its place.
type sessionChange struct {
	id, engine, from string
	opening          sessionSwapEvent
	closing          chan struct{} // Stop cancels the rollback's wait for the TUN.
	done             chan struct{} // Stop or a newer change invalidates the guard.
	geoAssetsDir     string
	ownTraffic       *owntraffic.Policy
	invalid          string
	mayLack          []string // nil for a change that may lack any list
	// of is the mark of the only session the change is for, nil for whichever
	// runs.
	of *string
}

func newSessionChange(engine string, opts map[string]string) *sessionChange {
	change := &sessionChange{id: opts[sessionSwapIDOption], engine: engine, of: sessionSwapOf(opts)}
	if lists, given := opts[sessionSwapMayLackOption]; given {
		change.mayLack = strings.Split(lists, ",")
	}
	return change
}

func sessionSwapOf(opts map[string]string) *string {
	if mark, named := opts[sessionSwapOfOption]; named {
		return &mark
	}
	return nil
}

func (c *sessionChange) event(phase, reason, text string) sessionSwapEvent {
	return sessionSwapEvent{ID: c.id, Phase: phase, Engine: c.engine, From: c.from, Reason: reason, Text: text}
}

// All transitions and replay share turn. Replaying an opening preserves its revision.
func (x *CoreController) swapSource() string {
	if x.swapInstance == "" {
		x.swapInstance = rand.Text()
	}
	return x.swapInstance
}

// sessionMark names the running session among all that this controller has:
// every start, stop, change and rollback moves it. The caller holds turn.
func (x *CoreController) sessionMark() string {
	return fmt.Sprintf("%s:%d", x.swapSource(), x.swapRevision)
}

// usableMark is the mark a client is given with a 510 or a 511. It is empty
// while no change can be taken: with no session, for a proxy, with a change
// open. A change that names it can still get 3 for what it asks. The caller
// holds turn.
func (x *CoreController) usableMark() string {
	s := x.current.Load()
	if !sessionSwapSupported || !x.connected(s) || s.opts.proxyPort > 0 || x.change != nil {
		return ""
	}
	return x.sessionMark()
}

// mayChange: the session a change names, if any, is the one that runs, with no
// other change under way. The caller holds turn.
func (x *CoreController) mayChange(of *string) bool {
	return of == nil || x.change == nil && *of == x.sessionMark()
}

func (x *CoreController) clearSessionChanges() {
	if x.change != nil {
		close(x.change.done)
		if x.change.closing != nil {
			close(x.change.closing)
		}
	}
	x.change = nil
	x.lastSwap = nil
	x.swapRevision++
}

type sessionSnapshot struct {
	Instance string            `json:"instance"`
	Revision uint64            `json:"revision"`
	Engine   string            `json:"engine"`
	Open     *sessionSwapEvent `json:"open,omitempty"`
	Last     *sessionSwapEvent `json:"last,omitempty"`
	SwapOf   string            `json:"swapOf,omitempty"`
	LeftOut  []string          `json:"leftOut"`
}

// emitOwedEnd is the snapshot a replay is still owed once no session runs. The
// caller holds turn.
func (x *CoreController) emitOwedEnd() {
	if x.snapshotPending {
		x.emitSessionSnapshot("")
	}
}

func (x *CoreController) emitSessionSnapshot(engine string) {
	x.snapshotPending = false
	snapshot := sessionSnapshot{Instance: x.swapSource(), Revision: x.swapRevision, Engine: engine, Last: x.lastSwap, SwapOf: x.usableMark(), LeftOut: x.leftOutGeoLists()}
	if x.change != nil {
		snapshot.Open = &x.change.opening
	}
	payload, _ := json.Marshal(snapshot)
	x.emitStatus(SessionSnapshotEvent, string(payload))
}

func (x *CoreController) emitSessionSwap(event sessionSwapEvent) {
	var leftOut []string
	if event.Phase != swapSwitching {
		leftOut = x.leftOutGeoLists()
	}
	if event.Revision == 0 {
		x.swapRevision++
		event.Instance, event.Revision = x.swapSource(), x.swapRevision
		if event.Phase == swapSwitching {
			x.change.opening = event
		} else {
			// A replay repeats it when its mark may be of the past.
			last := event
			x.lastSwap = &last
			event.SwapOf = x.usableMark()
		}
	}
	payload, _ := json.Marshal(struct {
		sessionSwapEvent
		LeftOut []string `json:"leftOut,omitzero"`
	}{event, leftOut})
	x.emitStatus(SessionSwapEvent, string(payload))
}

// changingEngine is an engine whose sessions can take the place of one another
// on the core's tunnel.
type changingEngine interface {
	links(config string) ([]string, error)
	startOnTunnel(x *CoreController, s *engineSession) (engineRun, error)
	// readGeoListBeside reads a list of the folder in xray.location.asset and
	// leaves alone what the running session of either engine reads.
	readGeoListBeside(kind routing.MatchKind, value string) error
}

// changeSession answers a start with sessionSwapOption. glitchCoreResultReplace
// means that nothing was touched and the tunnel cannot stand through this
// change: the caller stops the session and starts the next. With
// sessionSwapOfOption it also means that the session named is not the one that
// runs, or that a change is under way. Any other answer comes with its events.
func (x *CoreController) changeSession(id string, request EngineStartRequest) int32 {
	engine, ok := engineRegistry[id].(changingEngine)
	current := x.current.Load()
	if !ok || current == nil || request.TunFD > 0 {
		return glitchCoreResultReplace
	}
	o, err := optsFromRequest(request, id)
	reason := "invalid opts"
	var next *engineSession
	if err == nil {
		next = &engineSession{x: x, engine: id, opts: o, tookOver: true}
		reason = "invalid config"
		next.links, err = engine.links(request.Config)
	}
	change := newSessionChange(id, request.Opts)
	change.geoAssetsDir = o.geoAssetsDir
	if err != nil {
		change.invalid = fmt.Sprintf("[%s] %s: %s", engineDisplayName(id), reason, logfmt.Scrub(err.Error()))
	} else if change.ownTraffic, err = ownTrafficFromRequest(request); err != nil {
		logfmt.Warnf("[Engine] own traffic policy seed refused: %v", owntraffic.Reason(err))
	}
	return x.beginChange(change, next, engine)
}

func (x *CoreController) refuseChange(engine string, opts map[string]string, message string) int32 {
	change := newSessionChange(engine, opts)
	change.invalid = message
	return x.beginChange(change, nil, nil)
}

// keepsTunnel: both sessions want the tunnel that stands.
func keepsTunnel(current, next engineOpts) bool {
	return current.proxyPort <= 0 && next.proxyPort <= 0 && sameTunnel(current, next)
}

func (x *CoreController) beginChange(change *sessionChange, next *engineSession, engine changingEngine) int32 {
	x.turn.Lock()
	defer x.turn.Unlock()
	if !x.mayChange(change.of) {
		return glitchCoreResultReplace
	}
	s := x.current.Load()
	if !sessionSwapSupported || !validSwapID.MatchString(change.id) || !x.connected(s) || s.opts.proxyPort > 0 ||
		x.change != nil && x.change.closing != nil ||
		runtime.GOOS != "windows" && change.engine == "xray" && !s.platformTun ||
		next != nil && !keepsTunnel(s.opts, next.opts) {
		return glitchCoreResultReplace
	}
	if next != nil {
		next.platformTun = s.platformTun
	}
	change.from = s.engine
	if x.change != nil {
		close(x.change.done)
		x.emitSessionSwap(x.change.event(swapFailed, swapSuperseded, ""))
	}
	change.done = make(chan struct{})
	x.change = change
	x.emitSessionSwap(change.event(swapSwitching, "", ""))
	if change.invalid != "" && s.parkedTraffic.Load() == nil {
		x.failChange(change, swapFailedStart, change.invalid)
		endReplaceHold("the change was refused")
		return glitchCoreResultError
	}

	start := engineStart{mark: s.mark, geoAssetsDir: change.geoAssetsDir}
	x.starts.begin(start)
	noteReplaceStart(start.mark)
	endFetchPass()
	endPings()
	go func() {
		defer x.starts.end(start)
		awaitTunnelPings()
		x.runChange(change, next, engine)
	}()
	if change.invalid != "" {
		return glitchCoreResultError
	}
	return glitchCoreResultSuccess
}

// Caller holds turn.
func (x *CoreController) failChange(change *sessionChange, reason, message string) {
	logfmt.Errorf("%s", message)
	x.change = nil
	x.emitSessionSwap(change.event(swapFailed, reason, message))
}

// Tests can hold a change at each step.
var sessionChangeStep = func(step string) {}

// The Android JNI bridge installs the platform check at library initialization.
var (
	confirmSessionGuard func(string) bool
	finishSessionGuard  func(string)
)

func closeForChange(run engineRun) {
	if waiting, ok := run.(interface{ closeAndWait() }); ok {
		waiting.closeAndWait()
		return
	}
	run.close()
}

// The caller holds coreMutex.
func (x *CoreController) closePendingChange() {
	if pending := x.pendingChange; pending != nil {
		x.pendingChange = nil
		closeForChange(pending.run)
	}
}
