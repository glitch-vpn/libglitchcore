package core

import (
	"encoding/json"
	"fmt"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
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
	invalid      string
}

// geoFoldersInUse are the folders the running session and the one to take its
// place read their geo lists from, and running the first of them: mihomo reads
// them again whenever its server connections are reset.
func (x *CoreController) geoFoldersInUse() (running string, all []string) {
	x.turn.Lock()
	defer x.turn.Unlock()
	if s := x.current.Load(); s != nil && s.mark == x.sessionGen.Load() {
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

// changingEngine is an engine whose sessions can take the place of one another
// on the core's tunnel.
type changingEngine interface {
	links(config string) ([]string, error)
	startOnTunnel(x *CoreController, s *engineSession) (engineRun, error)
}

// changeSession answers a start with sessionSwapOption. glitchCoreResultReplace
// means that nothing was touched and the tunnel cannot stand through this
// change: the caller stops the session and starts the next. Any other answer
// comes with its events.
func (x *CoreController) changeSession(id string, req EngineStartRequest) int32 {
	engine, ok := engineRegistry[id].(changingEngine)
	current := x.current.Load()
	if !ok || current == nil || req.TunFD > 0 {
		return glitchCoreResultReplace
	}
	o, err := optsFromRequest(req, id)
	reason := "invalid opts"
	var next *engineSession
	if err == nil {
		next = &engineSession{x: x, engine: id, opts: o, tookOver: true}
		reason = "invalid config"
		next.links, err = engine.links(req.Config)
	}
	change := &sessionChange{engine: id, geoAssetsDir: o.geoAssetsDir}
	if err != nil {
		change.invalid = fmt.Sprintf("[%s] %s: %s", engineDisplayName(id), reason, logfmt.Scrub(err.Error()))
	} else if change.ownTraffic, err = ownTrafficFromRequest(req); err != nil {
		logfmt.Warnf("[Engine] own traffic policy seed refused: %v", owntraffic.Reason(err))
	}
	return x.beginChange(change, next, engine)
}

func (x *CoreController) refuseChange(engine, message string) int32 {
	return x.beginChange(&sessionChange{engine: engine, invalid: message}, nil, nil)
}

// keepsTunnel: both sessions want the tunnel that stands.
func keepsTunnel(current, next engineOpts) bool {
	return current.proxyPort <= 0 && next.proxyPort <= 0 && sameTunnel(current, next)
}

func (x *CoreController) beginChange(change *sessionChange, next *engineSession, engine changingEngine) int32 {
	x.turn.Lock()
	defer x.turn.Unlock()
	s := x.current.Load()
	if s == nil || s.mark != x.sessionGen.Load() || s.opts.proxyPort > 0 ||
		next != nil && !keepsTunnel(s.opts, next.opts) {
		return glitchCoreResultReplace
	}
	change.from = s.engine
	if x.change != nil {
		x.emitSessionSwap(x.change.event(swapFailed, swapSuperseded, ""))
	}
	x.change = change
	x.emitSessionSwap(change.event(swapSwitching, "", ""))
	if change.invalid != "" && s.parkedTraffic.Load() == nil {
		x.failChange(change, change.invalid)
		endReplaceHold("the change was refused")
		return glitchCoreResultError
	}

	start := engineStart{mark: s.mark}
	x.starts.begin(start)
	noteReplaceStart(start.mark)
	go func() {
		defer x.starts.end(start)
		x.runChange(change, next, engine)
	}()
	if change.invalid != "" {
		return glitchCoreResultError
	}
	return glitchCoreResultSuccess
}

// Caller holds turn.
func (x *CoreController) failChange(change *sessionChange, message string) {
	logfmt.Errorf("%s", message)
	x.change = nil
	x.emitSessionSwap(change.event(swapFailed, swapFailedStart, message))
}

// Tests can hold a change at each step.
var sessionChangeStep = func(step string) {}
