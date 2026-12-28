package core

import (
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// trafficBlockMu is held across a block's change and the event for it, so a replay emits in that order.
var trafficBlockMu sync.Mutex

// trafficBlockRequest is the JSON of SetTrafficBlock. on is required: a
// missing or null on is not a turn-off. keepWithinSeconds (1-60) makes a
// turn-on wait for keep; the same request with keep confirms it. holdSeconds
// makes it a request of replaceHold instead, which says nothing of the switch:
// 1-30 holds the traffic between two sessions, 0 ends that, and only
// localNetworks may go with it.
type trafficBlockRequest struct {
	On                bool   `json:"on"`
	LocalNetworks     bool   `json:"localNetworks"`
	Keep              bool   `json:"keep"`
	KeepWithinSeconds int    `json:"keepWithinSeconds,omitempty"`
	Trial             uint64 `json:"trial,omitempty"`
	HoldSeconds       *int   `json:"holdSeconds,omitempty"`
}

func (r *trafficBlockRequest) UnmarshalJSON(data []byte) error {
	var raw struct {
		On                *bool  `json:"on"`
		LocalNetworks     bool   `json:"localNetworks"`
		Keep              bool   `json:"keep"`
		KeepWithinSeconds *int   `json:"keepWithinSeconds"`
		Trial             uint64 `json:"trial,omitempty"`
		HoldSeconds       *int   `json:"holdSeconds"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw.HoldSeconds != nil {
		if raw.On != nil || raw.Keep || raw.KeepWithinSeconds != nil || raw.Trial != 0 ||
			*raw.HoldSeconds < 0 || *raw.HoldSeconds > replaceHoldMax {
			return errReplaceHold
		}
		*r = trafficBlockRequest{LocalNetworks: raw.LocalNetworks, HoldSeconds: raw.HoldSeconds}
		return nil
	}
	if raw.On == nil {
		return errTrafficBlockNeedsOn
	}
	if raw.KeepWithinSeconds != nil && (*raw.KeepWithinSeconds < trafficBlockKeepMin || *raw.KeepWithinSeconds > trafficBlockKeepMax) {
		return errTrafficBlockKeepWindow
	}
	if raw.Keep && raw.KeepWithinSeconds != nil {
		return errTrafficBlockKeepWindow
	}
	r.On = *raw.On
	r.LocalNetworks = raw.LocalNetworks
	r.Keep = raw.Keep
	r.Trial = raw.Trial
	r.HoldSeconds = nil
	r.KeepWithinSeconds = 0
	if raw.KeepWithinSeconds != nil {
		r.KeepWithinSeconds = *raw.KeepWithinSeconds
	}
	return nil
}

// trafficBlockEvent is the payload of TrafficBlockEvent. error is set when a
// change, or the service's reading of a block it found at start, did not
// succeed. on is the block actually in effect. A turn-on that cannot install,
// because the token has no per-service SID or the service is not automatic,
// reports on false unless the block-all filters are already in effect. A
// successful turn-off echoes the localNetworks the caller sent.
// awaitingKeep is the seconds left, on the service's clock, while a turn-on
// waits to be kept, and trial is the id a keep must name. notKept is a
// turn-on the service put back: on the event for that, and, after a restart,
// the first time a subscribed client is sent it. linkRelay is a service that opens
// relays past the block (link_relay).
type trafficBlockEvent struct {
	On            bool   `json:"on"`
	LocalNetworks bool   `json:"localNetworks"`
	Error         string `json:"error,omitempty"`
	AwaitingKeep  int    `json:"awaitingKeep,omitempty"`
	NotKept       bool   `json:"notKept,omitempty"`
	Trial         uint64 `json:"trial,omitempty"`
	LinkRelay     bool   `json:"linkRelay,omitempty"`
}

// Results of SetTrafficBlock. 0 is success and 1 is a change the service
// could not apply; the event carries the error. 5 is a service token with
// no per-service SID: the service needs a restart, nothing new is installed,
// and event 601 is on false unless a filter set is already committed.
// 6 is a service whose start type is not automatic: BFE would leave the
// persistent filters disabled, so nothing new is installed, and event 601
// names that. The installer sets the start type; the core does not change it.
const (
	trafficBlockBadRequest   = 2
	trafficBlockUnsupported  = 3
	trafficBlockNoService    = 4
	trafficBlockNeedsRestart = 5
	trafficBlockNotAutomatic = 6
)

// errTrafficBlockNeedsRestart is the per-service SID missing from this
// process. The installer sets the SID type; it is in the token only after
// the service starts again.
var errTrafficBlockNeedsRestart = errors.New("the service needs a restart")

// errTrafficBlockNeedsOn is a request that omits on. A missing or null on
// is not a turn-off.
var errTrafficBlockNeedsOn = errors.New("the traffic block request needs on")

// errTrafficBlockNotAutomatic is a service that is not set to start
// automatically. BFE disables its persistent filters (FWPM_FILTER_FLAG_DISABLED).
var errTrafficBlockNotAutomatic = errors.New("the service is not set to start automatically")

// SetTrafficBlock is the PC-wide kill switch, and the hold between two
// sessions. The JSON is trafficBlockRequest. It is refused off Windows and, on
// Windows, without the service: the block is not installed in an elevated app
// process. A hold is refused as well while this process runs a proxy session,
// which has no tunnel to replace.
func SetTrafficBlock(requestJSON string) int32 {
	if !trafficBlockSupported {
		return trafficBlockUnsupported
	}
	var request trafficBlockRequest
	if err := json.Unmarshal([]byte(requestJSON), &request); err != nil {
		return trafficBlockBadRequest
	}
	if useServiceIPC {
		if request.HoldSeconds != nil {
			if ctl := globalController.Load(); ctl != nil && ctl.anyLocalEngineRunning() {
				return trafficBlockNoService
			}
		}
		code, err := serviceSetTrafficBlock(requestJSON)
		if err != nil {
			logfmt.Warnf("[traffic] service set failed: %v", err)
			return trafficBlockNoService
		}
		if request.HoldSeconds != nil && code == ResultSuccess {
			serviceHoldAsked.Store(*request.HoldSeconds > 0)
		}
		return code
	}
	if !buildModeService {
		return trafficBlockNoService
	}
	ctl := globalController.Load()
	if ctl == nil {
		return ResultError
	}
	return runFFICall(func() int32 { return ctl.applyTrafficBlock(request) })
}

// serviceHoldAsked says that this client's service was asked to hold between
// sessions and has not been sent a start since.
var serviceHoldAsked atomic.Bool

// endServiceHoldForProxy ends the service's hold when the session taking over
// is a proxy session: it runs in this process, and the service never sees it.
func endServiceHoldForProxy() {
	if !serviceHoldAsked.Swap(false) {
		return
	}
	if _, err := serviceSetTrafficBlock(`{"holdSeconds":0}`); err != nil {
		logfmt.Warnf("[traffic] service hold not ended: %v", err)
	}
}

func (x *CoreController) applyTrafficBlock(request trafficBlockRequest) int32 {
	if request.HoldSeconds != nil {
		return trafficBlockResult(commitReplaceHold(*request.HoldSeconds, request.LocalNetworks))
	}
	return trafficBlockResult(commitTrafficBlock(request))
}

func trafficBlockNoticeHasNotKept(message string) bool {
	var event trafficBlockEvent
	if err := json.Unmarshal([]byte(message), &event); err != nil {
		return false
	}
	return event.NotKept
}

func trafficBlockResult(err error) int32 {
	switch {
	case err == nil:
		return ResultSuccess
	case errors.Is(err, errTrafficBlockNeedsRestart):
		return trafficBlockNeedsRestart
	case errors.Is(err, errTrafficBlockNotAutomatic):
		return trafficBlockNotAutomatic
	case errors.Is(err, errTrafficBlockNoKeep), errors.Is(err, errTrafficBlockKeepWindow), errors.Is(err, errTrafficBlockTrial):
		return trafficBlockBadRequest
	default:
		return ResultError
	}
}

func publishTrafficBlock(on, local bool, problem error, force bool) {
	trafficBlockMu.Lock()
	publishTrafficBlockLocked(on, local, problem, force)
	trafficBlockMu.Unlock()
}

// publishTrafficBlockLocked stores the payload and emits it before returning.
// The caller holds trafficBlockMu, including across the Windows change the
// event describes.
func publishTrafficBlockLocked(on, local bool, problem error, force bool) {
	event := trafficBlockEvent{On: on, LocalNetworks: local}
	if on {
		if left, trial := trafficBlockAwaiting(time.Now()); left > 0 {
			event.AwaitingKeep = left
			event.Trial = trial
		}
	}
	publishTrafficBlockNoticeLocked(event, problem, force, false)
}

// publishTrafficBlockNoticeLocked stores the payload and emits it before
// returning. The caller holds trafficBlockMu. once emits event with notKept
// and caches it without, so the next replay does not say it again.
func publishTrafficBlockNoticeLocked(event trafficBlockEvent, problem error, force, once bool) {
	if adapterErr := blockAdapter.reconcile(event.On, time.Now()); adapterErr != nil {
		problem = errors.Join(problem, adapterErr)
	}
	if event.AwaitingKeep > 0 && blockAdapter.os != nil {
		event.AwaitingKeep, event.Trial = trafficBlockAwaiting(time.Now())
	}
	if problem != nil {
		event.Error = logfmt.Scrub(problem.Error())
	}
	event.LinkRelay = buildModeService
	shown := event
	stored := event
	if once {
		stored.NotKept = false
	}
	shownMsg, err := json.Marshal(shown)
	if err != nil {
		return
	}
	storedMsg, err := json.Marshal(stored)
	if err != nil {
		return
	}
	shownText := string(shownMsg)
	ctl := globalController.Load()
	if ctl == nil {
		return
	}
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	ctl.trafficBlockJSON.Store(string(storedMsg))
	// A SetTrafficBlock the caller repeats has to be delivered. Sync and
	// the tunnel refresh share one payload across a timer and must not.
	if !force && !once && prev == shownText {
		return
	}
	ctl.emitStatus(TrafficBlockEvent, shownText)
}

// trafficBlockObserved is how the service reads the block for a replay.
// Nil replays the cached event. The service points it at WFP.
var trafficBlockObserved func() (on bool, local bool, err error)

// replayTrafficBlock re-sends the block. The service reads WFP, so a repair
// whose sync failed is still reported; a client asks the service instead of
// replaying an empty cache.
func (x *CoreController) replayTrafficBlock() {
	if useServiceIPC {
		return
	}
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	if replayTrafficBlockFromObservation() {
		return
	}
	text, _ := x.trafficBlockJSON.Load().(string)
	if text == "" {
		return
	}
	x.emitStatus(TrafficBlockEvent, text)
}
