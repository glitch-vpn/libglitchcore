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
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

type serviceStatusEvent struct {
	Type      string `json:"type"`
	Code      int32  `json:"code"`
	Message   string `json:"message"`
	Timestamp string `json:"ts"`
}

var ensureServiceIPC = sync.OnceFunc(func() { go serviceEventLoop() })

func serviceEventLoop() {
	runServiceEventLoop(func() (net.Conn, error) { return dialService(eventPipeValueName, 2*time.Second) }, time.Second, nil, InvalidateOwnTraffic)
}

// runServiceEventLoop relays the service's events until quit closes (never, in
// production). Every subscription after the first, once it has been made, says
// ServiceReattached once: a restarted service has none of what the client set
// on it, and whoever set it has to set it again. The first subscription says
// nothing, since the client has set nothing yet.
func runServiceEventLoop(dial func() (net.Conn, error), retryDelay time.Duration, quit <-chan struct{}, invalidate func()) {
	pause := func() bool {
		select {
		case <-quit:
			return false
		case <-time.After(retryDelay):
			return true
		}
	}
	subscribedBefore := false
	for {
		select {
		case <-quit:
			return
		default:
		}
		conn, err := dial()
		if err != nil {
			logfmt.Warnf("[IPC] dial event pipe failed: %v", err)
			if !pause() {
				return
			}
			continue
		}
		// The service reads who subscribes once a byte has arrived.
		if _, err := conn.Write([]byte{ownTrafficEventSubscription}); err != nil {
			logfmt.Warnf("[IPC] event pipe write error: %v", err)
			_ = conn.Close()
			if !pause() {
				return
			}
			continue
		}
		if ctl := globalController.Load(); subscribedBefore && ctl != nil {
			ctl.emitStatus(ServiceReattached, "[service] Reattached")
		}
		subscribedBefore = true
		scanner := bufio.NewScanner(conn)
		scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
		for scanner.Scan() {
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
		_ = conn.Close()
		invalidate()
		if !pause() {
			return
		}
	}
}

// serviceEngineStart/Stop/Status forward the engine-neutral request to the
// service, which dispatches via its own registry (tun2socks config rides along,
// separate process).
func serviceEngineStart(id string, req EngineStartRequest) error {
	mtu, udpTimeoutSec := currentTun2SocksConfig()
	reqJSON, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshal engine request: %w", err)
	}
	_, err = callService("engine_start", map[string]any{
		"engineId":      id,
		"request":       string(reqJSON),
		"mtu":           mtu,
		"udpTimeoutSec": udpTimeoutSec,
	})
	return err
}

func serviceEngineStop(id string) error {
	_, err := callService("engine_stop", map[string]any{"engineId": id})
	return err
}

func serviceEngineStatus(id string) (bool, error) {
	resp, err := callService("engine_status", map[string]any{"engineId": id})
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
	return payload.Running, nil
}

func serviceSetVerbosity(level int) error {
	_, err := callService("set_status_verbosity", map[string]any{"level": level})
	return err
}

func serviceSetConnInspector(enabled bool) error {
	_, err := callService("set_conn_inspector", map[string]any{"enabled": enabled})
	return err
}

func serviceSetMemoryLimit(bytes int64) error {
	_, err := callService("set_memory_limit", map[string]any{"bytes": bytes})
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
	_, err := callService("replay_session", nil)
	return err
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
