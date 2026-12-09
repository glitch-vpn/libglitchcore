package core

import (
	"encoding/json"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// trafficBlockRequest is the JSON of SetTrafficBlock.
type trafficBlockRequest struct {
	On            bool `json:"on"`
	LocalNetworks bool `json:"localNetworks"`
}

// trafficBlockEvent is the payload of TrafficBlockEvent. error is set when a
// change, or the service's reading of a block it found at start, did not
// succeed. on is the block actually in effect, except a successful turn-off
// echoes the localNetworks the caller sent.
type trafficBlockEvent struct {
	On            bool   `json:"on"`
	LocalNetworks bool   `json:"localNetworks"`
	Error         string `json:"error,omitempty"`
}

// Results of SetTrafficBlock. 0 is success and 1 is a change the service
// could not apply; the event carries the error.
const (
	trafficBlockBadRequest  = 2
	trafficBlockUnsupported = 3
	trafficBlockNoService   = 4
)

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
	if err := commitTrafficBlock(request.On, request.LocalNetworks); err != nil {
		return ResultError
	}
	return ResultSuccess
}

func publishTrafficBlock(on, local bool, problem error) {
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
	if prev == text {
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
