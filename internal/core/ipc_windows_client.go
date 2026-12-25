//go:build windows && !service

package core

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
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

func setServiceProcessLocked(processID uint32) {
	last := serviceProcess.Swap(processID)
	if last != processID {
		serviceProcessVersion.Add(1)
	}
	if last != 0 && last != processID {
		emitServiceGone()
	}
}

// A fresh start owns the session even before the next subscription.
// Other command replies can only discover a process when none is tracked.
func observeServiceProcess(processID uint32, version uint64, freshStart bool) {
	serviceProcessMu.Lock()
	defer serviceProcessMu.Unlock()
	last := serviceProcess.Load()
	if processID != 0 && serviceProcessVersion.Load() == version && (last == 0 || freshStart) {
		setServiceProcessLocked(processID)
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
	defer serviceProcessMu.Unlock()
	if current != last && serviceProcessVersion.Load() == version {
		setServiceProcessLocked(0)
	}
}

func emitServiceGone() {
	if ctl := globalController.Load(); ctl != nil {
		ctl.sendStatus(ServiceGone, "[service] Gone", true)
	}
}

func serviceEventLoop() {
	dial := func() (net.Conn, uint32, error) { return dialService(eventPipeValueName, 2*time.Second) }
	runServiceEventLoop(dial, lookUpServiceProcessID, time.Second, nil, InvalidateOwnTraffic, replayMissedSession)
}

// replayMissedSession asks again for a replay that was requested before the
// first subscription, when no pipe could bring it. A sink registered later
// asks for its own.
func replayMissedSession() {
	if ctl := globalController.Load(); ctl != nil && statusCallbackRegistered.Load() {
		ctl.replayToClient()
	}
}

// runServiceEventLoop relays the service's events until quit closes (never, in
// production). Every subscription after the first, once the service has
// answered it, says ServiceReattached once: a restarted service has none of
// what the client set on it, and whoever set it has to set it again. The first
// subscription says nothing, since the client has set nothing yet, and calls
// firstSubscribed. ServiceGone comes before ServiceReattached when the process
// is another one.
func runServiceEventLoop(dial func() (net.Conn, uint32, error), processID func() (uint32, error), retryDelay time.Duration, quit <-chan struct{}, invalidate, firstSubscribed func()) {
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
		version := serviceProcessVersion.Load()
		conn, servedBy, err := dial()
		if err != nil {
			logfmt.Warnf("[IPC] dial event pipe failed: %v", err)
		} else if relayServiceEvents(conn, servedBy, version, invalidate, func() {
			if !subscribedBefore {
				// Apart, as the replay's answer needs the lock held here.
				go firstSubscribed()
			} else if ctl := globalController.Load(); ctl != nil {
				ctl.sendStatus(ServiceReattached, "[service] Reattached", true)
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
func relayServiceEvents(conn net.Conn, servedBy uint32, version uint64, invalidate, subscribed func()) bool {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(serviceSubscribeLimit))
	// The service reads who subscribes once a byte has arrived.
	if _, err := conn.Write([]byte{ownTrafficEventSubscription}); err != nil {
		logfmt.Warnf("[IPC] event pipe write error: %v", err)
		return false
	}
	defer func() {
		serviceProcessMu.Lock()
		defer serviceProcessMu.Unlock()
		if serviceProcessVersion.Load() == version {
			invalidate()
		}
	}()
	answered := false
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		if !answered {
			_ = conn.SetDeadline(time.Time{})
		}
		var evt serviceStatusEvent
		parseErr := json.Unmarshal(scanner.Bytes(), &evt)
		serviceProcessMu.Lock()
		tracked, currentVersion := serviceProcess.Load(), serviceProcessVersion.Load()
		// A command can discover the same authenticated process during this
		// dial. More than one intervening change may have retired its PID.
		if !answered && tracked == servedBy && currentVersion == version+1 {
			version = currentVersion
		}
		if servedBy == 0 || currentVersion != version || answered && tracked != servedBy {
			serviceProcessMu.Unlock()
			return answered
		}
		if !answered {
			setServiceProcessLocked(servedBy)
			version = serviceProcessVersion.Load()
			answered = true
			subscribed()
		}
		if parseErr == nil {
			if evt.Type == ownTrafficInvalidationType {
				invalidate()
			} else if evt.Code == ConnEvent {
				if recording := relayedConnRecording(evt.Message); recording != 0 {
					deliverEvent(statusEvent{code: ConnEvent, message: evt.Message, recording: recording}, true)
				}
			} else if evt.Code != OwnTrafficEvent {
				// The client owns leases and their generation counter.
				if ctl := globalController.Load(); ctl != nil && relayedLogPasses(evt.Code, evt.Message) {
					ctl.sendStatus(evt.Code, evt.Message, true)
				}
			}
		}
		serviceProcessMu.Unlock()
		if parseErr != nil {
			logfmt.Warnf("[IPC] parse event failed: %v", parseErr)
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

func callEngineStart(id string, request EngineStartRequest, expectedProcess uint32) (serviceResponse, error) {
	version := serviceProcessVersion.Load()
	mtu, udpTimeoutSec := currentTun2SocksConfig()
	reqJSON, err := json.Marshal(request)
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
		observeServiceProcess(resp.processID, version, !sessionSwapAsked(request))
	}
	return resp, err
}

// serviceSessionChange is a start with sessionSwapOption, and its result. A
// service that does not know the option would answer it as a start over a
// running session, "already running", so it is asked first. One that does not
// know sessionSwapOfOption would change whichever session runs.
func serviceSessionChange(id string, request EngineStartRequest) (int32, error) {
	pong, err := callServiceWithin(serviceAnswerLimit, "ping", nil)
	if err != nil {
		return 0, err
	}
	var service struct {
		SessionSwapID bool `json:"sessionSwapId"`
		SessionSwapOf bool `json:"sessionSwapOf"`
	}
	if err := json.Unmarshal(pong.Data, &service); err != nil || !service.SessionSwapID {
		return glitchCoreResultReplace, nil
	}
	if _, named := request.Opts[sessionSwapOfOption]; named && !service.SessionSwapOf {
		return glitchCoreResultReplace, nil
	}
	resp, err := callEngineStart(id, request, pong.processID)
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

// serviceSetConnInspector returns the service's number for the recording.
func serviceSetConnInspector(enabled bool) (recording uint64, err error) {
	resp, err := callServiceWithin(serviceAnswerLimit, "set_conn_inspector", map[string]any{"enabled": enabled})
	if err != nil || len(resp.Data) == 0 {
		return 0, err
	}
	var answer struct {
		Recording uint64 `json:"recording"`
	}
	err = json.Unmarshal(resp.Data, &answer)
	return answer.Recording, err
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
	version := serviceProcessVersion.Load()
	resp, err := callServiceWithin(serviceAnswerLimit, "replay_session", nil)
	if err != nil {
		return err
	}
	if len(resp.Data) == 0 {
		serviceProcessMu.Lock()
		defer serviceProcessMu.Unlock()
		subscribed := serviceProcess.Load()
		if serviceProcessVersion.Load() == version &&
			(subscribed == 0 || subscribed == resp.processID) {
			deliverStatus(SessionSnapshotEvent, `{"legacy":true}`, true)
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

// serviceFetchPass opens a command pipe that becomes the connection the service
// made. A service that restarted since is another one, which the caller did not
// ask.
func serviceFetchPass(host string, port uint16) (func(context.Context) (net.Conn, error), error) {
	servedBy, err := lookUpServiceProcessID()
	if err != nil {
		return nil, owntraffic.Unavailable
	}
	return func(ctx context.Context) (net.Conn, error) {
		deadline := time.Now().Add(fetchPassAnswerLimit)
		conn, processID, err := dialServiceCommand(commandPipeValueName, fetchPassPipeLimit)
		if err != nil {
			return nil, owntraffic.Unavailable
		}
		if processID != servedBy {
			conn.Close()
			return nil, owntraffic.Stale
		}
		defer context.AfterFunc(ctx, func() { conn.Close() })()
		reader, err := askFetchPass(conn, deadline, host, port)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return &fetchPassPipe{Conn: conn, reader: reader}, nil
	}, nil
}

func askFetchPass(conn net.Conn, deadline time.Time, host string, port uint16) (*bufio.Reader, error) {
	_ = conn.SetDeadline(deadline)
	command := map[string]any{"action": "fetch_pass", "payload": map[string]any{"host": host, "port": port}}
	if json.NewEncoder(conn).Encode(command) != nil {
		return nil, owntraffic.Unavailable
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	var answer serviceResponse
	if err != nil || json.Unmarshal(line, &answer) != nil {
		return nil, owntraffic.Unavailable
	}
	if !answer.OK {
		// Any other text is the pipe's own refusal.
		if reason := owntraffic.Failure(answer.Error); owntraffic.Reason(reason) == reason {
			return nil, reason
		}
		return nil, owntraffic.Unavailable
	}
	_ = conn.SetDeadline(time.Time{})
	return reader, nil
}

// fetchPassPipe reads what came behind the service's answer first.
type fetchPassPipe struct {
	net.Conn
	reader *bufio.Reader
}

func (p *fetchPassPipe) Read(b []byte) (int, error) { return p.reader.Read(b) }

const (
	pingPipeLimit = 2 * time.Second
	// pingAnswerLimit is over the longest a single link can take.
	pingAnswerLimit = 90 * time.Second
)

var clientPingSlots = make(chan struct{}, servicePingRuns)

// serviceMeasurePings has the service measure the links: the only process the
// kill switch lets out, so the times are the same with it and without. False is
// for a machine whose service is not there to ask or does not know the command.
func serviceMeasurePings(caller context.Context, req pinger.Request, onResult func(pinger.Result)) ([]pinger.Result, bool) {
	if !useServiceIPC || len(req.Links) == 0 {
		return nil, false
	}
	if _, err := lookUpServiceProcessID(); err != nil {
		return nil, false
	}
	select {
	case clientPingSlots <- struct{}{}:
		defer func() { <-clientPingSlots }()
	case <-caller.Done():
		return []pinger.Result{}, true
	}
	results := make([]pinger.Result, 0, len(req.Links))
	seen := make([]bool, len(req.Links))
	// The service does not know a proxy session's keys, which are this process's.
	asked, inUse := slices.Clone(req.Links), make([]bool, len(req.Links))
	for i, link := range asked {
		if inUse[i] = sessionUsesKeysOf(link); inUse[i] {
			asked[i] = ""
		}
	}
	for from := 0; from < len(asked) && caller.Err() == nil; {
		links := asked[from:]
		links = links[:servicePingPart(links)]
		known := askServicePings(caller, servicePingRequest(req, links), func(result pinger.Result) {
			if result.Index < 0 || result.Index >= len(links) || seen[from+result.Index] {
				return
			}
			result.Index += from
			if inUse[result.Index] {
				result = pinger.Result{Index: result.Index, Error: pinger.ErrNotMeasured.Error()}
			}
			seen[result.Index] = true
			results = append(results, result)
			if onResult != nil {
				onResult(result)
			}
		})
		if !known {
			return nil, false
		}
		from += len(links)
	}
	return withNotMeasured(caller, results, len(req.Links), onResult), true
}

// askServicePings hands over the results of one run as they come. What a run
// that is refused or cut short leaves out was not measured.
func askServicePings(ctx context.Context, req pinger.Request, onResult func(pinger.Result)) (known bool) {
	conn, _, err := dialServiceCommand(commandPipeValueName, pingPipeLimit)
	if err != nil {
		return true
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	_ = conn.SetDeadline(time.Now().Add(pingAnswerLimit))
	if json.NewEncoder(conn).Encode(map[string]any{"action": measurePingsAction, "payload": req}) != nil {
		return true
	}
	lines := json.NewDecoder(conn)
	var answer serviceResponse
	if err := lines.Decode(&answer); err != nil || !answer.OK {
		return !strings.HasPrefix(answer.Error, "unknown action")
	}
	for range req.Links {
		var result pinger.Result
		_ = conn.SetDeadline(time.Now().Add(pingAnswerLimit))
		if lines.Decode(&result) != nil {
			return true
		}
		onResult(result)
	}
	return true
}
