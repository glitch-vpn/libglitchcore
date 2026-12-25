package core

import (
	"errors"
	"log"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// replaceHoldMax is the longest a hold may ask for, in seconds.
const replaceHoldMax = 30

// errReplaceHold is a holdSeconds outside 0-30, or one sent together with a
// field of the switch. Both are a bad request.
var errReplaceHold = errors.New("holdSeconds must be from 0 to 30 and goes without on, keep, keepWithinSeconds and trial")

// replaceHold holds the traffic outside the tunnel while one session takes the
// place of another, with the switch's rules and whatever the switch says. Its
// filters live in a dynamic WFP session, so they go with the process. It is no
// state of the switch: nothing is stored and event 601 does not speak of it.
//
// The caller asks for it before it stops the old session. One stop after the
// request is that session's and leaves the hold; a start after it is the new
// session's, and the hold ends when that start does, up or failed. A start
// that was under way before the request is the old session's and ends nothing.
//
// While the switch is on its own filters stand and the hold has none; it lays
// them before the switch's go. All of it is guarded by trafficBlockMu.
type replaceHold struct {
	active  bool
	local   bool
	filters *replaceHoldFilters
	stopped bool // the old session's stop was taken
	started bool // the new session's start was taken
	mark    int64
	limit   *time.Timer
	// generation tells a limit that fired from one the hold has replaced.
	generation uint64
}

// replaceHoldFilters is one filter set in effect.
type replaceHoldFilters struct {
	tunnel uint64 // the interface id of the tunnel the set permits; 0 for none
	lift   func()
}

var sessionReplace replaceHold

// commitReplaceHold begins the hold for at most seconds, or ends it with 0. A
// nil error for a hold says that the traffic is held from here on. With an
// error nothing of it is in effect, and no session is touched.
func commitReplaceHold(seconds int, local bool) error {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	endWorkPastTunnel()
	if seconds == 0 {
		sessionReplace.end("the caller ended it")
		return nil
	}
	return sessionReplace.begin(local, time.Duration(seconds)*time.Second)
}

// begin starts the hold, or starts a standing one over. A failure leaves a
// standing one, with its own limit.
func (h *replaceHold) begin(local bool, limit time.Duration) error {
	if !heldOn() {
		if err := h.lay(local); err != nil {
			logfmt.Errorf("[traffic] hold between sessions: %v", err)
			return err
		}
	}
	h.active, h.local, h.stopped, h.started = true, local, false, false
	h.yieldToSwitch()
	if h.limit != nil {
		h.limit.Stop()
	}
	h.generation++
	generation := h.generation
	h.limit = time.AfterFunc(limit, func() {
		trafficBlockMu.Lock()
		defer trafficBlockMu.Unlock()
		if h.generation == generation {
			h.end("its limit passed")
		}
	})
	log.Printf("[traffic] holding between sessions for at most %s", limit)
	return nil
}

func (h *replaceHold) end(reason string) {
	if !h.active {
		return
	}
	h.active = false
	h.generation++
	h.limit.Stop()
	h.lift()
	log.Printf("[traffic] hold between sessions ended: %s", reason)
}

// lay puts a new filter set in effect before the standing one goes.
func (h *replaceHold) lay(local bool) error {
	next, err := layReplaceHold(local)
	if err != nil {
		return err
	}
	h.lift()
	h.filters = &next
	return nil
}

func (h *replaceHold) lift() {
	if h.filters != nil {
		h.filters.lift()
		h.filters = nil
	}
}

// coverSwitchOff lays the hold's filters while the switch's still stand. It
// never keeps the switch from going off.
func (h *replaceHold) coverSwitchOff() {
	if !h.active || h.filters != nil {
		return
	}
	if err := h.lay(h.local); err != nil {
		logfmt.Errorf("[traffic] hold between sessions: %v", err)
	}
}

// yieldToSwitch lifts the hold's filters once the switch's stand, and takes
// the switch's word on local networks.
func (h *replaceHold) yieldToSwitch() {
	if heldOn() {
		h.local = heldLocal()
		h.lift()
	}
}

// followTunnel permits the new session's adapter when it is not the one the
// filters were laid with.
func (h *replaceHold) followTunnel(tunnel uint64) {
	if h.filters == nil || tunnel == 0 || tunnel == h.filters.tunnel {
		return
	}
	if err := h.lay(h.local); err != nil {
		logfmt.Errorf("[traffic] hold between sessions: %v", err)
	}
}

// replaceHoldActive says that names have to be asked of the physical
// interface's resolvers, as while the switch is on.
func replaceHoldActive() bool {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	return sessionReplace.active
}

func endReplaceHold(reason string) {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	sessionReplace.end(reason)
}

// noteReplaceStop counts a stop, one refused because nothing runs included:
// the first since the request is the old session's, and any other is a
// disconnect.
func noteReplaceStop() {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	h := &sessionReplace
	if h.stopped || h.started {
		h.end("the session was stopped")
		return
	}
	h.stopped = h.active
}

func noteReplaceStart(mark int64) {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	if sessionReplace.active {
		sessionReplace.started, sessionReplace.mark = true, mark
	}
}

// finishReplaceStart ends the hold with the start requested since it began,
// whatever became of that start.
func finishReplaceStart(mark int64, reason string) {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	if sessionReplace.started && sessionReplace.mark == mark {
		sessionReplace.end(reason)
	}
}
