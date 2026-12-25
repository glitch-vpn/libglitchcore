//go:build windows && !service

package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func init() { pingServers = pingByService }

// pingByService has the service measure the links: the only process the kill
// switch lets out, so the times are the same with it and without. This process
// measures beside a session of its own, and where there is no service to ask.
// Every link has a result unless the caller stops the run.
func pingByService(caller context.Context, req pinger.Request, onResult func(pinger.Result)) []pinger.Result {
	results := make([]pinger.Result, 0, len(req.Links))
	arrived := make([]bool, len(req.Links))
	var arriving sync.Mutex
	take := func(result pinger.Result) {
		arriving.Lock()
		defer arriving.Unlock()
		if i := result.Index; i >= 0 && i < len(arrived) && !arrived[i] {
			results, arrived[i] = append(results, result), true
			if onResult != nil {
				onResult(result)
			}
		}
	}
	if !askServicePings(caller, req, take) && !blockHoldsThisProcess() {
		measurePingsHere(caller, req, take)
	}
	for i := 0; i < len(req.Links) && caller.Err() == nil; i++ {
		take(pinger.Result{Index: i, Error: pinger.ErrNotMeasured.Error()})
	}
	slices.SortFunc(results, func(a, b pinger.Result) int { return a.Index - b.Index })
	return results
}

// askServicePings hands over the service's results as they come. It is false for
// a service that is not there, or does not know the command.
func askServicePings(caller context.Context, req pinger.Request, onResult func(pinger.Result)) bool {
	start := untilNextStart.Load() // before the look at what runs, so that none slips by
	ctl := globalController.Load()
	if !useServiceIPC || sessionStarts() || ctl != nil && ctl.anyLocalEngineRunning() {
		return false
	}
	if _, err := lookUpServiceProcessID(); err != nil {
		return false
	}
	conn, _, err := dialServiceCommand(commandPipeValueName, 2*time.Second)
	if err != nil {
		return true
	}
	defer conn.Close()
	hangUp := func() { conn.Close() }
	defer context.AfterFunc(caller, hangUp)()
	defer context.AfterFunc(start, hangUp)()
	_ = json.NewEncoder(conn).Encode(map[string]any{"action": "measure_pings", "payload": req})
	lines := json.NewDecoder(conn)
	var answer serviceResponse
	if err := lines.Decode(&answer); err != nil || !answer.OK {
		return !strings.HasPrefix(answer.Error, "unknown action")
	}
	for range req.Links {
		var result pinger.Result
		if lines.Decode(&result) != nil {
			break
		}
		onResult(result)
	}
	return true
}

// blockHoldsThisProcess asks Windows' filters, which outlive a service that
// stopped: connecting a UDP socket sends nothing. Tests replace both.
var blockHoldsThisProcess = func() bool {
	for _, far := range []string{"192.0.2.1:443", "[2001:db8::1]:443"} { // a machine may have one family alone
		conn, err := farDialer.Dial("udp", far)
		if err == nil {
			_ = conn.Close()
			return false
		}
		if errors.Is(err, windows.WSAEACCES) {
			return true
		}
	}
	return false
}

var farDialer net.Dialer
