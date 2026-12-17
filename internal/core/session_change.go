package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"reflect"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// sessionSwapOption asks EngineStart to put the session in the place of the
// running one, whose tunnel stands through it.
const sessionSwapOption = "swap"

func sessionSwapAsked(req EngineStartRequest) bool { return boolOpt(req.Opts[sessionSwapOption]) }

// What became of a change, the payload of SessionSwapEvent. Each change that
// was begun is ended by one switched or one failed, before the next begins; a
// stop ends it with the session and says nothing of it.
const (
	swapSwitching = "switching"
	swapSwitched  = "switched"
	swapFailed    = "failed"

	// swapFailedStart: the new session did not start; text says why.
	swapFailedStart = "start"
	// swapSuperseded: another change was asked for.
	swapSuperseded = "superseded"
)

type sessionSwapEvent struct {
	Phase  string `json:"phase"`
	Engine string `json:"engine"`
	From   string `json:"from"`
	Reason string `json:"reason,omitempty"`
	Text   string `json:"text,omitempty"`
}

// sessionChange is one request to change the session, from then until it is
// carried out, fails, or another or a stop takes its place.
type sessionChange struct {
	engine, from string
	geoAssetsDir string
	ownTraffic   *owntraffic.Policy
}

// geoFoldersInUse are the folders the running session and the one to take its
// place read their geo lists from, and running the first of them: mihomo reads
// them again whenever its server connections are reset.
func (x *CoreController) geoFoldersInUse() (running string, all []string) {
	x.turn.Lock()
	defer x.turn.Unlock()
	if s := x.current.Load(); s != nil && !s.over.Load() {
		running = s.opts.geoAssetsDir
		all = append(all, running)
	}
	if x.change != nil {
		all = append(all, x.change.geoAssetsDir)
	}
	return running, all
}

func (c *sessionChange) event(phase, reason, text string) sessionSwapEvent {
	return sessionSwapEvent{Phase: phase, Engine: c.engine, From: c.from, Reason: reason, Text: text}
}

func (x *CoreController) emitSessionSwap(event sessionSwapEvent) {
	payload, _ := json.Marshal(event)
	x.emitStatus(SessionSwapEvent, string(payload))
}

// flowRules is what decides where a flow goes. With equal ones a direct
// connection of the session before is still direct for the next.
type flowRules struct {
	routing      routing.Profile
	dns          dnsconfig.Config
	dnsServer    string
	sniffing     bool
	geoAssetsDir string
}

func flowRulesOf(o engineOpts) flowRules {
	return flowRules{routing: o.routing, dns: o.dns, dnsServer: o.dnsServer, sniffing: o.sniffing, geoAssetsDir: o.geoAssetsDir}
}

func (r flowRules) same(other flowRules) bool { return reflect.DeepEqual(r, other) }

// changingEngine is an engine whose sessions can take the place of one another
// on the core's tunnel.
type changingEngine interface {
	links(config string) ([]string, error)
	// prepare starts the session's engine beside the running one, with no flow
	// going to it.
	prepare(x *CoreController, s *engineSession) (engineRun, error)
}

// changeSession answers a start with sessionSwapOption. glitchCoreResultReplace
// means that nothing was touched and the tunnel cannot stand through this
// change: the caller stops the session and starts the next. Any other answer
// comes with its events.
func (x *CoreController) changeSession(id string, req EngineStartRequest) int32 {
	engine, ok := engineRegistry[id].(changingEngine)
	current := x.current.Load()
	if !ok || current == nil || current.over.Load() || req.TunFD > 0 {
		return glitchCoreResultReplace
	}
	o, err := optsFromRequest(req, id)
	reason := "invalid opts"
	if err == nil && !keepsTunnel(current.opts, o) {
		return glitchCoreResultReplace
	}
	next := &engineSession{x: x, engine: id, opts: o, rules: flowRulesOf(o), tookOver: true}
	if err == nil {
		reason = "invalid config"
		next.links, err = engine.links(req.Config)
	}
	if err != nil {
		return x.refuseChange(id, fmt.Sprintf("[%s] %s: %s", engineDisplayName(id), reason, logfmt.Scrub(err.Error())))
	}
	change := &sessionChange{engine: id, geoAssetsDir: o.geoAssetsDir}
	if !x.beginChange(change) {
		return glitchCoreResultReplace
	}
	if change.ownTraffic, err = ownTrafficFromRequest(req); err != nil {
		logfmt.Warnf("[Engine] own traffic policy seed refused: %v", owntraffic.Reason(err))
	}
	start := engineStart{mark: current.mark}
	x.starts.begin(start)
	noteReplaceStart(start.mark)
	go func() {
		defer x.starts.end(start)
		defer finishReplaceStart(start.mark, "the change of session finished")
		x.runChange(change, next, engine.prepare)
	}()
	return glitchCoreResultSuccess
}

// refuseChange answers a change whose request is no good. It is the last one
// asked for all the same, so one under way gives way to it, and the session
// that runs stays.
func (x *CoreController) refuseChange(engine, text string) int32 {
	change := &sessionChange{engine: engine}
	if !x.beginChange(change) {
		return glitchCoreResultReplace
	}
	x.failChange(change, text)
	endReplaceHold("the change was refused")
	return glitchCoreResultError
}

// keepsTunnel: both sessions want the tunnel that stands.
func keepsTunnel(current, next engineOpts) bool {
	return current.proxyPort <= 0 && next.proxyPort <= 0 && sameTunnel(current, next)
}

// beginChange puts the change in the place of one still under way. False is a
// session that has ended meanwhile.
func (x *CoreController) beginChange(change *sessionChange) bool {
	x.turn.Lock()
	defer x.turn.Unlock()
	s := x.current.Load()
	if s == nil || s.over.Load() {
		return false
	}
	change.from = s.engine
	if x.change != nil {
		x.emitSessionSwap(x.change.event(swapFailed, swapSuperseded, ""))
	}
	x.change = change
	x.emitSessionSwap(change.event(swapSwitching, "", ""))
	return true
}

// failChange ends the change, unless something else has.
func (x *CoreController) failChange(change *sessionChange, text string) {
	x.turn.Lock()
	defer x.turn.Unlock()
	if x.change != change {
		return
	}
	logfmt.Errorf("%s", text)
	x.change = nil
	x.emitSessionSwap(change.event(swapFailed, swapFailedStart, text))
}

func (x *CoreController) changeStands(change *sessionChange) bool {
	x.turn.Lock()
	defer x.turn.Unlock()
	return x.change == change
}

// sessionChangeStep runs at each step of a change; tests hold it there, or ask
// for something else.
var sessionChangeStep = func(step string) {}

var errChangeOvertaken = errors.New("another change or a stop came first")

// runChange is the body of a change. The running session carries everything
// until the next one's engine runs, and stays if that fails. Holding coreMutex
// puts changes, starts and stops one after another: a change that another has
// overtaken gives up as soon as it gets there, and a stop waits for the one
// under way to see that it was stopped.
func (x *CoreController) runChange(change *sessionChange, next *engineSession, prepare func(*CoreController, *engineSession) (engineRun, error)) {
	sessionChangeStep("asked")
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	if !x.changeStands(change) {
		return
	}
	current := x.current.Load()
	sessionChangeStep("preparing")
	run, err := prepare(x, next)
	if err == nil {
		next.run = run
		sessionChangeStep("prepared")
		if err = x.handOver(change, current, next); err == nil {
			sessionChangeStep("switched")
			return
		}
		run.close()
	}
	applyGeoAssetsDir(current.opts.geoAssetsDir)
	if errors.Is(err, errChangeOvertaken) {
		log.Printf("[%s] %v; not switching", engineDisplayName(next.engine), err)
		return
	}
	x.failChange(change, startFailureText(engineDisplayName(next.engine), err))
}
