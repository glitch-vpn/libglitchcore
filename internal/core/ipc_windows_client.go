//go:build windows && !service

package core

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"golang.org/x/sys/windows"
)

type serviceStatusEvent struct {
	Type      string `json:"type"`
	Code      int32  `json:"code"`
	Message   string `json:"message"`
	Timestamp string `json:"ts"`
}

var ensureServiceIPC = sync.OnceFunc(func() { go serviceEventLoop() })

const (
	// serviceSubscribeLimit bounds a subscription's write and the wait for the
	// frame the service answers it with.
	serviceSubscribeLimit = 2 * time.Second
	// serviceAnswerLimit bounds a status question or a setting, which the
	// service answers without waiting on an engine.
	serviceAnswerLimit = 2 * time.Second
	// serviceProcessCheckInterval keeps a process that ended between two dials
	// from going unnoticed until the second.
	serviceProcessCheckInterval = 250 * time.Millisecond
)

// serviceProcess is the process that took this client's last subscription or
// engine start, or before either the one that said an engine runs. It is 0
// before the first and once ServiceGone was said for it.
var (
	serviceProcess        atomic.Uint32
	serviceProcessVersion atomic.Uint64
	serviceProcessMu      sync.Mutex
)

func useServiceProcess(processID uint32) {
	serviceProcessMu.Lock()
	last := serviceProcess.Swap(processID)
	if last != processID {
		serviceProcessVersion.Add(1)
	}
	serviceProcessMu.Unlock()
	if last != 0 && last != processID {
		emitServiceGone()
	}
}

// A fresh start owns the session even before the next subscription.
// Other command replies can only discover a process when none is tracked.
func observeServiceProcess(processID uint32, version uint64, freshStart bool) {
	serviceProcessMu.Lock()
	last := serviceProcess.Load()
	changed := processID != 0 && processID != last && serviceProcessVersion.Load() == version && (last == 0 || freshStart)
	if changed {
		serviceProcess.Store(processID)
		serviceProcessVersion.Add(1)
	}
	serviceProcessMu.Unlock()
	if changed && last != 0 {
		emitServiceGone()
	}
}

func reportServiceProcessGone(lookUp func() (uint32, error)) {
	// Read before the look-up, so a start in a newer process is not compared
	// with an older answer.
	serviceProcessMu.Lock()
	last, version := serviceProcess.Load(), serviceProcessVersion.Load()
	serviceProcessMu.Unlock()
	if last == 0 {
		return
	}
	current, err := lookUp()
	if err != nil && !errors.Is(err, errServiceNotRunning) && !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return
	}
	serviceProcessMu.Lock()
	gone := current != last && serviceProcessVersion.Load() == version && serviceProcess.CompareAndSwap(last, 0)
	if gone {
		serviceProcessVersion.Add(1)
	}
	serviceProcessMu.Unlock()
	if gone {
		emitServiceGone()
	}
}

func emitServiceGone() {
	if ctl := globalController.Load(); ctl != nil {
		ctl.emitStatus(ServiceGone, "[service] Gone")
	}
}

func serviceEventLoop() {
	dial := func() (net.Conn, uint32, error) { return dialService(eventPipeValueName, 2*time.Second) }
	runServiceEventLoop(dial, lookUpServiceProcessID, time.Second, nil, InvalidateOwnTraffic)
}

// runServiceEventLoop relays the service's events until quit closes (never, in
// production). Every subscription after the first, once the service has
// answered it, says ServiceReattached once: a restarted service has none of
// what the client set on it, and whoever set it has to set it again. The first
// subscription says nothing, since the client has set nothing yet. ServiceGone
// comes before it when the process is another one.
func runServiceEventLoop(dial func() (net.Conn, uint32, error), processID func() (uint32, error), retryDelay time.Duration, quit <-chan struct{}, invalidate func()) {
	pause := func() bool {
		for left := retryDelay; left > 0; left -= serviceProcessCheckInterval {
			reportServiceProcessGone(processID)
			select {
			case <-quit:
				return false
			case <-time.After(min(left, serviceProcessCheckInterval)):
			}
		}
		return true
	}
	subscribedBefore := false
	for {
		select {
		case <-quit:
			return
		default:
		}
		reportServiceProcessGone(processID)
		started := time.Now()
		conn, servedBy, err := dial()
		if err != nil {
			logfmt.Warnf("[IPC] dial event pipe failed: %v", err)
		} else if relayServiceEvents(conn, invalidate, func() {
			useServiceProcess(servedBy)
			if ctl := globalController.Load(); subscribedBefore && ctl != nil {
				ctl.emitStatus(ServiceReattached, "[service] Reattached")
			}
			subscribedBefore = true
		}) && time.Since(started) >= retryDelay {
			// A subscription that held is dialed again at once; one that ends
			// as soon as it is made keeps the pause.
			continue
		}
		if !pause() {
			return
		}
	}
}

// relayServiceEvents subscribes on conn and relays what arrives until the pipe
// ends. It calls subscribed at the first frame, and reports whether one came.
func relayServiceEvents(conn net.Conn, invalidate, subscribed func()) bool {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(serviceSubscribeLimit))
	// The service reads who subscribes once a byte has arrived.
	if _, err := conn.Write([]byte{ownTrafficEventSubscription}); err != nil {
		logfmt.Warnf("[IPC] event pipe write error: %v", err)
		return false
	}
	defer invalidate()
	answered := false
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		if !answered {
			answered = true
			_ = conn.SetDeadline(time.Time{})
			subscribed()
		}
		line := scanner.Bytes()
		var evt serviceStatusEvent
		if err := json.Unmarshal(line, &evt); err != nil {
			logfmt.Warnf("[IPC] parse event failed: %v", err)
			continue
		}
		if evt.Type == ownTrafficInvalidationType {
			invalidate()
			continue
		}
		// The client owns leases and their public generation counter.
		if evt.Code == OwnTrafficEvent {
			continue
		}
		if ctl := globalController.Load(); ctl != nil && relayedLogPasses(evt.Code, evt.Message) {
			ctl.emitStatus(evt.Code, evt.Message)
		}
	}
	if err := scanner.Err(); err != nil {
		logfmt.Warnf("[IPC] event pipe read error: %v", err)
	}
	return answered
}

// serviceEngineStart/Stop/Status forward the engine-neutral request to the
// service, which dispatches via its own registry (tun2socks config rides along,
// separate process).
func serviceEngineStart(id string, req EngineStartRequest) error {
	_, err := callEngineStart(id, req, 0)
	return err
}

func callEngineStart(id string, req EngineStartRequest, expectedProcess uint32) (serviceResponse, error) {
	version := serviceProcessVersion.Load()
	mtu, udpTimeoutSec := currentTun2SocksConfig()
	reqJSON, err := json.Marshal(req)
	if err != nil {
		return serviceResponse{}, fmt.Errorf("marshal engine request: %w", err)
	}
	resp, err := callServiceForProcess(0, expectedProcess, "engine_start", map[string]any{
		"engineId":      id,
		"request":       string(reqJSON),
		"mtu":           mtu,
		"udpTimeoutSec": udpTimeoutSec,
	})
	if err == nil {
		observeServiceProcess(resp.processID, version, !sessionSwapAsked(req))
	}
	return resp, err
}

// serviceSessionChange is a start with sessionSwapOption, and its result. A
// service that does not know the option would answer it as a start over a
// running session, "already running", so it is asked first.
func serviceSessionChange(id string, req EngineStartRequest) (int32, error) {
	pong, err := callServiceWithin(serviceAnswerLimit, "ping", nil)
	if err != nil {
		return 0, err
	}
	var service struct {
		SessionSwapID bool `json:"sessionSwapId"`
	}
	if err := json.Unmarshal(pong.Data, &service); err != nil || !service.SessionSwapID {
		return glitchCoreResultReplace, nil
	}
	resp, err := callEngineStart(id, req, pong.processID)
	if err != nil {
		return 0, err
	}
	var answer struct {
		Result *int32 `json:"result"`
	}
	if err := json.Unmarshal(resp.Data, &answer); err != nil || answer.Result == nil {
		return 0, fmt.Errorf("%w: invalid session change acknowledgement", errServiceUnavailable)
	}
	switch *answer.Result {
	case glitchCoreResultSuccess, glitchCoreResultError, glitchCoreResultReplace:
		return *answer.Result, nil
	default:
		return 0, fmt.Errorf("%w: invalid session change result %d", errServiceUnavailable, *answer.Result)
	}
}

func serviceEngineStop(id string) error {
	_, err := callService("engine_stop", map[string]any{"engineId": id})
	return err
}

func serviceActiveEngineID() (id string, supported bool, err error) {
	version := serviceProcessVersion.Load()
	resp, err := callServiceWithin(serviceAnswerLimit, "engine_status", map[string]any{"engineId": ""})
	if err != nil {
		return "", false, err
	}
	var payload struct {
		EngineID *string `json:"engineId"`
	}
	if err := json.Unmarshal(resp.Data, &payload); err != nil {
		return "", false, err
	}
	if payload.EngineID == nil {
		return "", false, nil
	}
	if *payload.EngineID != "" {
		observeServiceProcess(resp.processID, version, false)
	}
	return *payload.EngineID, true, nil
}

func serviceEngineStatus(id string) (bool, error) {
	version := serviceProcessVersion.Load()
	resp, err := callServiceWithin(serviceAnswerLimit, "engine_status", map[string]any{"engineId": id})
	if err != nil {
		return false, err
	}
	var payload struct {
		Running bool `json:"running"`
	}
	if len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, &payload); err != nil {
			return false, err
		}
	}
	if payload.Running {
		observeServiceProcess(resp.processID, version, false)
	}
	return payload.Running, nil
}

func serviceSetVerbosity(level int) error {
	_, err := callServiceWithin(serviceAnswerLimit, "set_status_verbosity", map[string]any{"level": level})
	return err
}

func serviceSetConnInspector(enabled bool) error {
	_, err := callServiceWithin(serviceAnswerLimit, "set_conn_inspector", map[string]any{"enabled": enabled})
	return err
}

func serviceSetMemoryLimit(bytes int64) error {
	_, err := callServiceWithin(serviceAnswerLimit, "set_memory_limit", map[string]any{"bytes": bytes})
	return err
}

func serviceListenStats(interval time.Duration) error {
	_, err := callService("listen_stats", map[string]any{"interval_ms": int(interval / time.Millisecond)})
	return err
}

func serviceStopStats() error {
	_, err := callService("stop_stats", nil)
	return err
}

func serviceReplaySession() error {
	resp, err := callServiceWithin(serviceAnswerLimit, "replay_session", nil)
	if err != nil {
		return err
	}
	if len(resp.Data) == 0 {
		if subscribed := serviceProcess.Load(); subscribed == 0 || subscribed == resp.processID {
			postStatus(SessionSnapshotEvent, `{"legacy":true}`)
		}
		return nil
	}
	var data struct {
		SessionSnapshot bool `json:"sessionSnapshot"`
	}
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return err
	}
	if !data.SessionSnapshot {
		return errors.New("invalid session replay acknowledgement")
	}
	return nil
}

// hotspotPrepareTimeout bounds the wait for the service's repair of ICS.
const hotspotPrepareTimeout = 2 * time.Minute

// A hotspot command answers with its result code in Data, since an elevated
// refusal is not a transport failure.
func serviceHotspotResult(action string, payload map[string]any) (result int32, done bool, err error) {
	resp, err := callService(action, payload)
	if err != nil {
		return 0, false, err
	}
	var data struct {
		Result int32 `json:"result"`
		Done   *bool `json:"done"`
	}
	if len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, &data); err != nil {
			return 0, false, err
		}
	}
	return data.Result, data.Done == nil || *data.Done, nil
}

// servicePrepareHotspot asks until the service's repair is done: each command
// returns at once, so none holds the pipe while ICS restarts. The token names
// this wait, so the service gives the repair's answer to it alone.
func servicePrepareHotspot() (int32, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0, err
	}
	payload := map[string]any{"token": hex.EncodeToString(raw[:])}
	deadline := time.Now().Add(hotspotPrepareTimeout)
	for {
		result, done, err := serviceHotspotResult("prepare_hotspot", payload)
		if err != nil || done {
			return result, err
		}
		if time.Now().After(deadline) {
			return 0, errors.New("the service's repair of ICS did not finish in time")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func serviceSetHotspotSharing(request string) (int32, error) {
	result, _, err := serviceHotspotResult("set_hotspot_sharing", map[string]any{"request": request})
	return result, err
}

func serviceSetTrafficBlock(request string) (int32, error) {
	result, _, err := serviceHotspotResult("set_traffic_block", map[string]any{"request": request})
	return result, err
}

func serviceReplayTrafficBlock() error {
	_, err := callService("replay_traffic_block", nil)
	return err
}
