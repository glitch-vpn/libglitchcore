//go:build service && windows

package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const askForPings = `{"action":"measure_pings","payload":{"links":["a","b"],"timeoutMs":100000}}`

func (c *commandPipeClient) pingResult(t *testing.T) pinger.Result {
	t.Helper()
	if !c.replies.Scan() {
		t.Fatalf("no result: %v", c.replies.Err())
	}
	var result pinger.Result
	if err := json.Unmarshal(c.replies.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func noServicePings() bool { return len(servicePingSlots) == 0 }

func TestTheServicePingsInEveryStateOfTheSessionAndTheSwitch(t *testing.T) {
	session := func(state liveness.State) func(*passRig) {
		return func(rig *passRig) {
			s := &engineSession{x: rig.ctl, engine: "xray"}
			s.linkState.Store(int32(state))
			rig.ctl.current.Store(s)
		}
	}
	for name, arrange := range map[string]func(*passRig){
		"switch on, disconnected":  func(*passRig) {},
		"switch on, connected":     session(liveness.StateUp),
		"switch on, link down":     session(liveness.StateDown),
		"switch off, disconnected": func(*passRig) { trafficBlock.on = false },
		"switch off, connected":    func(rig *passRig) { trafficBlock.on = false; session(liveness.StateUp)(rig) },
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			arrange(rig)
			pastTunnel(t, func(_ context.Context, req pinger.Request, onResult func(pinger.Result)) {
				if req.Way == nil || !slices.Equal(req.Links, []string{"a", "b"}) || req.TimeoutMs != servicePingTimeoutMs || req.Concurrency > servicePingConcurrency {
					t.Errorf("measured %+v", req)
				}
				onResult(pinger.Result{Index: 1, Alive: true, DelayMs: 40, Engine: "xray"})
				onResult(pinger.Result{Index: 0, Error: "dead"})
			})
			client := rig.connect(t, pipeCaller{user: rig.user})
			if resp := client.send(t, askForPings); !resp.OK {
				t.Fatalf("refused: %s", resp.Error)
			}
			if first, second := client.pingResult(t), client.pingResult(t); first.DelayMs != 40 || first.Index != 1 || second.Error != "dead" {
				t.Errorf("got %+v, %+v", first, second)
			}
			client.waitClosed(t)
			if !noServicePings() {
				t.Error("the run is still counted")
			}
		})
	}
}

func TestTheServiceRefusesPings(t *testing.T) {
	for name, c := range map[string]struct {
		arrange func(*passRig)
		caller  string
		command string
	}{
		"to another user":          {caller: "1002", command: askForPings},
		"with the user unreadable": {arrange: func(rig *passRig) { rig.service.access.trafficHidden = true }, command: askForPings},
		"of no links":              {command: `{"action":"measure_pings","payload":{"links":[]}}`},
		"of too many links":        {command: fmt.Sprintf(`{"action":"measure_pings","payload":{"links":["a"%s]}}`, strings.Repeat(`,"a"`, servicePingLinks))},
		"past its two runs": {arrange: func(*passRig) {
			servicePingSlots <- struct{}{}
			servicePingSlots <- struct{}{}
		}, command: askForPings},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			slots := servicePingSlots
			servicePingSlots = make(chan struct{}, servicePingRuns)
			t.Cleanup(func() { servicePingSlots = slots })
			pastTunnel(t, func(context.Context, pinger.Request, func(pinger.Result)) { t.Error("measured") })
			caller := pipeCaller{user: rig.user}
			if c.caller != "" {
				caller.user = madeUpUserSID(t, c.caller)
			}
			if c.arrange != nil {
				c.arrange(rig)
			}
			if resp := rig.connect(t, caller).send(t, c.command); resp.OK {
				t.Error("admitted")
			}
		})
	}
}

func TestWhatEndsTheServicesPings(t *testing.T) {
	for name, end := range map[string]func(*passRig, *commandPipeClient){
		"the client leaves":        func(_ *passRig, client *commandPipeClient) { client.conn.Close() },
		"the client stops reading": func(*passRig, *commandPipeClient) {},
		"another user is served": func(rig *passRig, _ *commandPipeClient) {
			rig.service.access.changeServedUser(madeUpUserSID(t, "1002"), rig.service.onServedUserChange)
		},
		"a suspend": func(*passRig, *commandPipeClient) { onPowerEvent(powerEventSuspend) },
	} {
		t.Run(name, func(t *testing.T) {
			limit := servicePingWriteLimit
			servicePingWriteLimit = 100 * time.Millisecond
			t.Cleanup(func() { servicePingWriteLimit = limit })
			rig := newPassRig(t)
			started := make(chan struct{})
			ended := make(chan struct{})
			pastTunnel(t, func(ctx context.Context, _ pinger.Request, onResult func(pinger.Result)) {
				close(started)
				if name == "the client stops reading" {
					onResult(pinger.Result{Index: 0})
				}
				<-ctx.Done()
				close(ended)
			})
			client := rig.connect(t, pipeCaller{user: rig.user})
			if resp := client.send(t, askForPings); !resp.OK {
				t.Fatalf("refused: %s", resp.Error)
			}
			<-started
			end(rig, client)
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the run goes on")
			}
			go io.Copy(io.Discard, client.conn)
			<-client.done
			if !noServicePings() {
				t.Error("the run is still counted")
			}
		})
	}
}
