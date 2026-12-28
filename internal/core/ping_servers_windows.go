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
	start := untilNextStart.Load() // before the look at what runs, so that none slips by
	if !askServicePings(caller, start, req, take) && !blockHoldsThisProcess(caller) {
		measurePingsHere(caller, start, req, take)
	}
	for i := 0; i < len(req.Links) && caller.Err() == nil; i++ {
		take(pinger.Result{Index: i, Error: pinger.ErrNotMeasured.Error()})
	}
	slices.SortFunc(results, func(a, b pinger.Result) int { return a.Index - b.Index })
	return results
}

// askServicePings hands over the service's results as they come. It is false for
// a service that is not there, or does not know the command.
func askServicePings(caller, start context.Context, req pinger.Request, onResult func(pinger.Result)) bool {
	defer tunnelPings.enter()()
	if !useServiceIPC || sessionOfThisProcess() {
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
	// The service closes the pipe once its pings have closed their tunnels.
	end := func() {
		_ = conn.SetDeadline(time.Now().Add(tunnelPingsWait))
		_, _ = conn.Write([]byte{'\n'})
	}
	defer context.AfterFunc(caller, end)()
	defer context.AfterFunc(start, end)()
	// A long list is more than the pipe holds, and waits for the service to read.
	if json.NewEncoder(conn).Encode(map[string]any{"action": "measure_pings", "payload": req}) != nil {
		return true
	}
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

// sessionOfThisProcess is a proxy session's: the service knows nothing of it.
func sessionOfThisProcess() bool {
	ctl := globalController.Load()
	return sessionStarts() || ctl != nil && ctl.anyLocalEngineRunning()
}

// blockHoldsThisProcess says that Windows refuses this process a way out, as it
// does under a block that outlives its service. The addresses are nobody's, one a
// family, since a machine may have one alone. A family that is let out answers
// for both: a firewall may close the other, and the servers are still reached.
// Tests replace both.
var blockHoldsThisProcess = func(caller context.Context) bool {
	ctx, end := context.WithTimeout(caller, refusalWait)
	defer end()
	errs := make(chan error, 2)
	for _, far := range []string{"192.0.2.1:443", "[2001:db8::1]:443"} {
		go func() {
			conn, err := dialFar(ctx, "tcp", far) // a UDP socket connects without asking for a way out
			if err == nil {
				_ = conn.Close()
			}
			errs <- err
		}()
	}
	refused := false
	for range 2 {
		err := <-errs
		var unanswered net.Error
		if err == nil || errors.As(err, &unanswered) && unanswered.Timeout() {
			return false
		}
		refused = refused || errors.Is(err, windows.WSAEACCES)
	}
	return refused
}

// refusalWait is how long an address that is let out holds up the ping. Windows
// refuses at once.
const refusalWait = 300 * time.Millisecond

var dialFar = new(net.Dialer).DialContext
