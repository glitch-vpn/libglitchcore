package core

import (
	"encoding/json"
	"errors"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// trafficBlockRequest is the JSON of SetTrafficBlock.
type trafficBlockRequest struct {
	On            bool `json:"on"`
	LocalNetworks bool `json:"localNetworks"`
}

// trafficBlockEvent is the payload of TrafficBlockEvent. error is set when a
// change, or the service's reading of a block it found at start, did not
// succeed. on is the block actually in effect. A turn-on whose process has
// no per-service SID reports on false: nothing was installed. A successful
// turn-off echoes the localNetworks the caller sent.
type trafficBlockEvent struct {
	On            bool   `json:"on"`
	LocalNetworks bool   `json:"localNetworks"`
	Error         string `json:"error,omitempty"`
}

// Results of SetTrafficBlock. 0 is success and 1 is a change the service
// could not apply; the event carries the error. 5 is a service token with
// no per-service SID: the service needs a restart, nothing new is installed,
// and event 601 is on false unless a filter set is already committed.
const (
	trafficBlockBadRequest   = 2
	trafficBlockUnsupported  = 3
	trafficBlockNoService    = 4
	trafficBlockNeedsRestart = 5
)

// errTrafficBlockNeedsRestart is the per-service SID missing from this
// process. The installer sets the SID type; it is in the token only after
// the service starts again.
var errTrafficBlockNeedsRestart = errors.New("the service needs a restart")

// SetTrafficBlock is the PC-wide kill switch. The JSON is trafficBlockRequest.
// It is refused off Windows and, on Windows, without the service: the block
// is not installed in an elevated app process.
func SetTrafficBlock(requestJSON string) int32 {
	if !trafficBlockSupported {
		return trafficBlockUnsupported
	}
	var request trafficBlockRequest
	if err := json.Unmarshal([]byte(requestJSON), &request); err != nil {
		return trafficBlockBadRequest
	}
	if useServiceIPC {
		code, err := serviceSetTrafficBlock(requestJSON)
		if err != nil {
			logfmt.Warnf("[traffic] service set failed: %v", err)
			return trafficBlockNoService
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

func (x *CoreController) applyTrafficBlock(request trafficBlockRequest) int32 {
	return trafficBlockResult(commitTrafficBlock(request.On, request.LocalNetworks))
}

func trafficBlockResult(err error) int32 {
	switch {
	case err == nil:
		return ResultSuccess
	case errors.Is(err, errTrafficBlockNeedsRestart):
		return trafficBlockNeedsRestart
	default:
		return ResultError
	}
}

func publishTrafficBlock(on, local bool, problem error, force bool) {
	payload := trafficBlockEvent{On: on, LocalNetworks: local}
	if problem != nil {
		payload.Error = logfmt.Scrub(problem.Error())
	}
	msg, err := json.Marshal(payload)
	if err != nil {
		return
	}
	text := string(msg)
	ctl := globalController.Load()
	if ctl == nil {
		return
	}
	prev, _ := ctl.trafficBlockJSON.Load().(string)
	ctl.trafficBlockJSON.Store(text)
	// A SetTrafficBlock the caller repeats has to be delivered. Sync and
	// the tunnel refresh share one payload across a timer and must not.
	if !force && prev == text {
		return
	}
	ctl.emitStatus(TrafficBlockEvent, text)
}

// replayTrafficBlock re-sends the block. The service holds it; a client asks
// the service instead of replaying an empty cache.
func (x *CoreController) replayTrafficBlock() {
	if useServiceIPC {
		return
	}
	text, _ := x.trafficBlockJSON.Load().(string)
	if text == "" {
		return
	}
	x.emitStatus(TrafficBlockEvent, text)
}
