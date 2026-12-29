//go:build with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tun "github.com/metacubex/sing-tun"
	xrayCore "github.com/xtls/xray-core/core"
)

var changePairs = [][2]string{{"xray", "xray"}, {"xray", "mihomo"}, {"mihomo", "xray"}, {"mihomo", "mihomo"}}

func (r *changeRig) server(name string) string {
	return "server " + r.servers[name][strings.LastIndex(r.servers[name], ":")+1:]
}

func (r *changeRig) requireEvents(t *testing.T, want ...string) {
	t.Helper()
	if got := r.events.all(); !slices.Equal(got, want) {
		t.Errorf("events\n  %v, want\n  %v", got, want)
	}
}

// requireCarries: a new connection is answered by the server.
func (r *changeRig) requireCarries(t *testing.T, server string) {
	t.Helper()
	conn, err := r.dial(netip.AddrPortFrom(changeTestProxied, r.nextPort()))
	if err != nil {
		t.Fatalf("with %s: %v", server, err)
	}
	defer conn.Close()
	if by, _, err := askAnswering(conn, "who"); err != nil || by != server {
		t.Fatalf("a new connection was answered by %q (%v), want %s", by, err, server)
	}
}

// requireNothingLeft: after a stop no session, tunnel, engine or start is left,
// and nothing is held.
func (r *changeRig) requireNothingLeft(t *testing.T) {
	t.Helper()
	x := r.x
	waitFor(t, "every start and change to return", func() bool { return !x.starts.any(func(engineStart) bool { return true }) })
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	if x.current.Load() != nil || x.tunnel != nil || x.change != nil {
		t.Errorf("left: session %v, tunnel %v, change %v", x.current.Load(), x.tunnel, x.change)
	}
	mihomoConfigMu.Lock()
	if mihomoRuns != nil || mihomoLogSub != nil || mihomoConnQuit != nil {
		t.Error("mihomo still has a session's config, its log or its inspector")
	}
	mihomoConfigMu.Unlock()
	mihomoGate.mu.Lock()
	if mihomoGate.opened != nil || len(mihomoGate.held) != 0 {
		t.Error("mihomo's gate holds flows")
	}
	mihomoGate.mu.Unlock()
	if replaceHoldActive() {
		t.Error("the traffic is held")
	}
	requireAdapterFree(t)
}

// atStep runs do once, as a change gets to step. It must not be one that waits
// for the core.
func atStep(t *testing.T, step string, do func()) {
	t.Helper()
	var done atomic.Bool
	changeSteps.set(func(at string, _ int64) {
		if at == step && !done.Swap(true) {
			do()
		}
	})
	t.Cleanup(func() { changeSteps.set(nil) })
}

var changeSteps gateHook

func init() { sessionChangeStep = func(step string) { changeSteps.call(step, 0) } }

func TestSessionChange_AndroidGuardKeepsTrafficHeld(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		rollback bool
		outcome  string
	}{
		{name: "permit candidate", outcome: "permit"},
		{name: "refuse candidate", outcome: "refuse"},
		{name: "permit rollback", rollback: true, outcome: "permit"},
		{name: "refuse rollback", rollback: true, outcome: "refuse"},
		{name: "stop before confirmation", outcome: "stop"},
		{name: "supersede confirmation", outcome: "supersede"},
		{name: "confirmation times out", outcome: "timeout"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			r := newChangeRig(t, "xray")
			r.events.forget()
			request := r.request("B")
			if scenario.rollback {
				request.Config = "nonsense://x"
			}
			if scenario.outcome == "timeout" {
				wait := sessionGuardWait
				sessionGuardWait = 150 * time.Millisecond
				t.Cleanup(func() { sessionGuardWait = wait })
			}

			standing := r.x.tunnel
			first := request.Opts[sessionSwapIDOption]
			checking := make(chan struct{})
			release := make(chan bool, 1)
			t.Cleanup(func() { close(release) })
			confirmSessionGuard = func(id string) bool {
				if id != first {
					return true
				}
				close(checking)
				return <-release
			}
			terminal := make(chan string, 1)
			finishSessionGuard = func(id string) {
				r.requireEvents(t, "switching xray>xray")
				terminal <- id
			}
			t.Cleanup(func() {
				confirmSessionGuard = nil
				finishSessionGuard = nil
			})
			if result := r.x.engineStart("xray", request); result != glitchCoreResultSuccess {
				t.Fatalf("change = %d", result)
			}
			select {
			case <-checking:
			case <-time.After(5 * time.Second):
				t.Fatal("the guard was never called")
			}
			standing.flows.mu.Lock()
			held := standing.flows.current == nil && standing.flows.ready != nil
			standing.flows.mu.Unlock()
			if !held {
				t.Fatal("traffic escaped while the guard was pending")
			}
			r.requireEvents(t, "switching xray>xray")

			switch scenario.outcome {
			case "permit":
				release <- true
				if scenario.rollback {
					r.events.waitFor(t, swapFailed, 1)
					r.requireEvents(t, "switching xray>xray", "failed xray>xray start")
					r.requireCarries(t, "A")
				} else {
					r.events.waitFor(t, swapSwitched, 1)
					r.requireCarries(t, "B")
				}
			case "refuse", "timeout":
				if scenario.outcome == "refuse" {
					release <- false
				}
				r.events.waitFor(t, "502", 1)
				r.requireEvents(t, "switching xray>xray", "failed xray>xray interface", "502")
				r.requireNothingLeft(t)
				select {
				case id := <-terminal:
					if id != first {
						t.Fatalf("terminal cleanup was for %q, want %q", id, first)
					}
				default:
					t.Fatal("terminal failure did not schedule platform cleanup")
				}
				if scenario.outcome == "timeout" {
					release <- true
				}
			case "stop":
				if result := r.x.engineStop("xray"); result != glitchCoreResultSuccess {
					t.Fatalf("stop = %d", result)
				}
				r.events.waitFor(t, "504", 1)
				r.requireEvents(t, "switching xray>xray", "503", "504")
				r.requireNothingLeft(t)
				release <- true
			case "supersede":
				if result := r.x.engineStart("xray", r.request("A")); result != glitchCoreResultSuccess {
					t.Fatalf("newer change = %d", result)
				}
				r.events.waitFor(t, swapSwitched, 1)
				r.requireEvents(t, "switching xray>xray", "failed xray>xray superseded", "switching xray>xray", r.server("A"), "switched xray>xray")
				r.requireCarries(t, "A")
				release <- true
			}
			select {
			case id := <-terminal:
				t.Errorf("unexpected terminal cleanup for %q", id)
			default:
			}
		})
	}
}

func TestSessionChange_TellsItsStepsInOrder(t *testing.T) {
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			r := newChangeRig(t, pair[0], pair[1])
			r.events.forget()
			r.change(t, pair[1], "B")
			way := pair[0] + ">" + pair[1]
			r.requireEvents(t, "switching "+way, r.server("B"), "switched "+way)
			r.requireCarries(t, "B")
			if active := r.x.activeEngineID(); active != pair[1] {
				t.Errorf("the engine that runs is %q", active)
			}
			for _, engine := range []string{"xray", "mihomo"} {
				if running := r.x.engineIsRunning(engine) == glitchCoreResultSuccess; running != (engine == pair[1]) {
					t.Errorf("%s runs = %v", engine, running)
				}
			}
		})
	}
}

// A runtime refusal restores the old configuration and its client-visible state.
func TestSessionChange_ThatCannotStartLeavesTheSession(t *testing.T) {
	for _, pair := range changePairs {
		for name, spoil := range map[string]func(*EngineStartRequest){
			"options":      func(request *EngineStartRequest) { request.Opts["routingTiers"] = "null" },
			"server":       func(request *EngineStartRequest) { request.Config = "nonsense://x" },
			"empty config": func(request *EngineStartRequest) { request.Config = "" },
		} {
			t.Run(pair[0]+" to "+pair[1]+"/"+name, func(t *testing.T) {
				r := newChangeRig(t, pair[0], pair[1])
				r.change(t, pair[0], "A")
				r.events.forget()
				session := r.x.current.Load()
				open, err := r.dial(netip.AddrPortFrom(changeTestProxied, r.nextPort()))
				if err != nil {
					t.Fatal(err)
				}
				defer open.Close()
				if _, _, err := askAnswering(open, strings.Repeat("a", 100)); err != nil {
					t.Fatal(err)
				}
				rx, tx := session.traffic()
				started := session.connectedAtUnixMs.Load()
				const ip = `{"ipv4":"192.0.2.10","ipv6Verdict":"unknown"}`
				session.ipStateJSON.Store(ip)
				request := r.request("B")
				spoil(&request)
				result := r.x.engineStart(pair[1], request)
				r.events.waitFor(t, swapFailed, 1)
				way := pair[0] + ">" + pair[1]
				r.requireEvents(t, "switching "+way, "failed "+way+" start")
				if early := name == "options"; early != (result == glitchCoreResultError) || !early && result != glitchCoreResultSuccess {
					t.Errorf("the answer is %d", result)
				}
				waitFor(t, "the change to return", func() bool { return !r.x.starts.any(func(engineStart) bool { return true }) })
				current := r.x.current.Load()
				if (current == session) != (name == "options") || current.over.Load() || current.connectedAtUnixMs.Load() != started {
					t.Error("the old session lost its start or was restarted at the wrong time")
				}
				currentIP, _ := current.ipStateJSON.Load().(string)
				newRX, newTX := current.traffic()
				if currentIP != ip || newRX < rx || newTX < tx {
					t.Errorf("rollback lost state: IP %q, bytes %d/%d from %d/%d", currentIP, newRX, newTX, rx, tx)
				}
				if current != session {
					requireChangeClosedTCP(t, open)
				}
				r.requireCarries(t, "A")
				// A reset makes mihomo's config again, from the folder it was made of.
				r.x.requestServerConnectionReset()
				time.Sleep(100 * time.Millisecond)
				r.requireCarries(t, "A")
				r.change(t, pair[1], "B")
				r.requireCarries(t, "B")
			})
		}
	}
}

// A stop asked at any step of a change, naming either engine of it, ends
// everything: the client hears of the stop and of no change after it.
func TestSessionChange_StoppedAtEachStep(t *testing.T) {
	for _, pair := range changePairs {
		for _, step := range []string{"asked", "stopping", "stopped", "preparing", "prepared", "switched"} {
			for _, named := range []int{0, 1} {
				t.Run(fmt.Sprintf("%s to %s, %s, naming the %s", pair[0], pair[1], step, []string{"old", "new"}[named]), func(t *testing.T) {
					r := newChangeRig(t, pair[0], pair[1])
					r.change(t, pair[0], "A")
					open, err := r.dial(netip.AddrPortFrom(changeTestDirect, 9000))
					if err != nil {
						t.Fatal(err)
					}
					defer open.Close()
					if _, _, err := askAnswering(open, "open"); err != nil {
						t.Fatal(err)
					}
					r.events.forget()
					atStep(t, step, func() {
						if result := r.x.engineStop(pair[named]); result != glitchCoreResultSuccess {
							t.Errorf("the stop = %d", result)
						}
					})
					if result := r.x.engineStart(pair[1], r.request("B")); result != glitchCoreResultSuccess {
						t.Fatalf("change = %d", result)
					}
					r.events.waitFor(t, "504", 1)
					way := pair[0] + ">" + pair[1]
					want := []string{"switching " + way}
					if step == "switched" {
						want = append(want, r.server("B"), "switched "+way)
					}
					r.requireEvents(t, append(want, "503", "504")...)
					r.requireNothingLeft(t)
					if _, _, err := askAnswering(open, "still"); err == nil {
						t.Error("a direct connection outlived the stop")
					}
				})
			}
		}
	}
}

func TestSessionChange_EndsTheFetchPassAndThePingsFirst(t *testing.T) {
	r := newChangeRig(t, "xray")
	pass, pings := standingFetchPass(t), untilNextStart.Load()
	leave := tunnelPings.enter()
	context.AfterFunc(pings, func() {
		time.Sleep(100 * time.Millisecond)
		leave()
	})
	atStep(t, "asked", func() {
		tunnelPings.mu.Lock()
		defer tunnelPings.mu.Unlock()
		if pass.Err() == nil || pings.Err() == nil || tunnelPings.count != 0 {
			t.Error("the change began beside a pass or a ping")
		}
	})
	r.change(t, "xray", "B")
}

// The last server asked for is the one the session ends on, however many were
// asked for before it and whatever each of them had come to: the ones it
// overtook are ended before it begins.
func TestSessionChange_TheLastOneWins(t *testing.T) {
	for _, step := range []string{"asked", "stopping", "stopped", "preparing", "prepared"} {
		t.Run("at "+step, func(t *testing.T) {
			r := newChangeRig(t, "xray", "mihomo")
			r.events.forget()
			atStep(t, step, func() {
				if result := r.x.engineStart("xray", r.request("B")); result != glitchCoreResultSuccess {
					t.Errorf("the second change = %d", result)
				}
			})
			if result := r.x.engineStart("mihomo", r.request("A")); result != glitchCoreResultSuccess {
				t.Fatalf("the first change = %d", result)
			}
			r.events.waitFor(t, swapSwitched, 1)
			r.requireEvents(t, "switching xray>mihomo", "failed xray>mihomo superseded", "switching xray>xray", r.server("B"), "switched xray>xray")
			r.requireCarries(t, "B")
		})
	}
	t.Run("invalid request while stopped", func(t *testing.T) {
		r := newChangeRig(t, "xray")
		r.events.forget()
		atStep(t, "stopped", func() {
			request := r.request("A")
			request.Opts["routingTiers"] = "null"
			if got := r.x.engineStart("xray", request); got != glitchCoreResultError {
				t.Errorf("invalid change returned %d", got)
			}
		})
		if got := r.x.engineStart("xray", r.request("B")); got != glitchCoreResultSuccess {
			t.Fatalf("change returned %d", got)
		}
		r.events.waitFor(t, swapFailed, 2)
		r.requireEvents(t, "switching xray>xray", "failed xray>xray superseded",
			"switching xray>xray", "failed xray>xray start")
		r.requireCarries(t, "A")
	})
	t.Run("ten at once", func(t *testing.T) {
		r := newChangeRig(t, "xray", "mihomo")
		r.events.forget()
		for i := range 10 {
			if result := r.x.engineStart([]string{"mihomo", "xray"}[i%2], r.request([]string{"A", "B"}[i%2])); result != glitchCoreResultSuccess {
				t.Fatalf("change %d = %d", i, result)
			}
		}
		waitFor(t, "the changes to return", func() bool { return !r.x.starts.any(func(engineStart) bool { return true }) })
		began, open := 0, ""
		all := r.events.all()
		for _, event := range all {
			switch phase, way, _ := strings.Cut(event, " "); phase {
			case swapSwitching:
				if open != "" {
					t.Errorf("%s began before %s ended", way, open)
				}
				began, open = began+1, way
			case swapSwitched, swapFailed:
				way, _, _ = strings.Cut(way, " ")
				if open == "" || way != open {
					t.Errorf("%s ended while %q was under way", way, open)
				}
				open = ""
			}
		}
		if began != 10 || open != "" || !strings.HasPrefix(all[len(all)-1], swapSwitched) {
			t.Errorf("%d changes began, %q is open, events %v", began, open, all)
		}
		r.requireCarries(t, "B")
	})
}

// What the tunnel cannot stand through is answered as such, with nothing
// touched and nothing said.
func TestSessionChange_ThatNeedsAnotherTunnelAsksForAReplace(t *testing.T) {
	r := newChangeRig(t, "xray")
	r.events.forget()
	session := r.x.current.Load()
	for name, change := range map[string]func(*EngineStartRequest){
		"IPv6 off":             func(request *EngineStartRequest) { request.Opts["disableIPv6"] = "1" },
		"local networks":       func(request *EngineStartRequest) { request.Opts["localNetworksDirect"] = "1" },
		"a proxy":              func(request *EngineStartRequest) { request.Opts["proxyPort"] = "1080" },
		"a new interface's fd": func(request *EngineStartRequest) { request.TunFD = 99 },
	} {
		request := r.request("B")
		change(&request)
		if result := r.x.engineStart("xray", request); result != glitchCoreResultReplace {
			t.Errorf("%s: the answer is %d, want %d", name, result, glitchCoreResultReplace)
		}
	}
	t.Setenv("GLITCH_TUN2SOCKS_MTU", "1300")
	if result := r.x.engineStart("xray", r.request("B")); result != glitchCoreResultReplace {
		t.Errorf("another MTU: the answer is %d, want %d", result, glitchCoreResultReplace)
	}
	r.requireEvents(t)
	if r.x.current.Load() != session {
		t.Error("the session is another")
	}
	if result := new(CoreController).engineStart("xray", r.request("B")); result != glitchCoreResultReplace {
		t.Errorf("with no session: the answer is %d, want %d", result, glitchCoreResultReplace)
	}
}

// markedSessions answers with the mark a client holds: that of the last event
// on the session, empty when it gave none.
func markedSessions(t *testing.T, next func(int32, string)) func() string {
	t.Helper()
	var mu sync.Mutex
	var mark string
	setStatusSink(func(code int32, raw string) {
		var event struct {
			SwapOf string `json:"swapOf"`
		}
		switch code {
		case SessionSwapEvent, SessionSnapshotEvent:
			if err := json.Unmarshal([]byte(raw), &event); err != nil {
				t.Error(err)
			}
			fallthrough
		case EngineConnecting, EngineConnected, EngineError, EngineDisconnecting, EngineDisconnected:
			mu.Lock()
			mark = event.SwapOf
			mu.Unlock()
		}
		next(code, raw)
	})
	t.Cleanup(func() { setStatusSink(nil) })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return mark
	}
}

// A change that names a session is made of that one only. Of any other nothing
// is touched and nothing said, whatever else the request asks for.
func TestSessionChange_OfANamedSession(t *testing.T) {
	for _, other := range []string{"mihomo", "xray"} { // the race detector leaves out the first
		t.Run("xray and "+other, func(t *testing.T) { changesTheNamedSession(t, other) })
	}
}

func changesTheNamedSession(t *testing.T, other string) {
	r := newChangeRig(t, "xray", other)
	mark := markedSessions(t, r.events.take)
	r.x.replaySession()
	first := mark()
	ask := func(engine, server, of string, options ...string) int32 {
		request := r.request(server)
		request.Opts[sessionSwapOfOption] = of
		for i := 0; i < len(options); i += 2 {
			request.Opts[options[i]] = options[i+1]
		}
		return r.x.engineStart(engine, request)
	}
	refuses := func(name, of string) {
		t.Helper()
		session, run := r.x.current.Load(), r.x.current.Load().run
		r.events.forget()
		for _, options := range [][]string{nil, {"routingTiers", "null"}} {
			if got := ask(other, "B", of, options...); got != glitchCoreResultReplace {
				t.Errorf("%s: the answer is %d, want %d", name, got, glitchCoreResultReplace)
			}
		}
		r.requireEvents(t)
		if r.x.current.Load() != session || session.run != run || r.x.change != nil {
			t.Errorf("%s: the running session was touched", name)
		}
	}
	instance, _, _ := strings.Cut(first, ":")
	for name, of := range map[string]string{
		"an empty mark": "", "no mark": "session", "no revision": instance + ":", "a longer mark": first + "0",
		"another instance": "another" + first[len(instance):],
	} {
		refuses(name, of)
	}
	r.requireCarries(t, "A")

	r.events.forget()
	if got := ask(other, "B", first); got != glitchCoreResultSuccess {
		t.Fatalf("the change of the running session = %d", got)
	}
	r.events.waitFor(t, swapSwitched, 1)
	second := mark()
	refuses("the session before the change", first)

	r.events.forget()
	if got := ask("xray", "A", second, "routingTiers", "null"); got != glitchCoreResultError {
		t.Fatalf("a request with bad options = %d", got)
	}
	r.events.waitFor(t, swapFailed, 1)
	refuses("the session before the refusal", second)

	r.events.forget()
	request := r.request("A")
	request.Config = "nonsense://new"
	request.Opts[sessionSwapOfOption] = mark()
	third := mark()
	if got := r.x.engineStart(other, request); got != glitchCoreResultSuccess {
		t.Fatalf("a change that rolls back = %d", got)
	}
	r.events.waitFor(t, swapFailed, 1)
	refuses("the session before the rollback", third)

	r.events.forget()
	if got := ask("xray", "A", mark()); got != glitchCoreResultSuccess {
		t.Fatalf("the change of the session put back = %d", got)
	}
	r.events.waitFor(t, swapSwitched, 1)
	r.requireCarries(t, "A")
}

// A change that names its session does not take the place of one under way,
// by whichever mark it names it.
func TestSessionChange_OfANamedSessionLeavesAnOpenChange(t *testing.T) {
	for _, step := range []string{"asked", "stopped", "prepared"} {
		t.Run(step, func(t *testing.T) {
			r := newChangeRig(t, "xray")
			mark := markedSessions(t, r.events.take)
			r.x.replaySession()
			before := mark()
			r.events.forget()
			atStep(t, step, func() {
				if got := mark(); got != "" {
					t.Errorf("the open change was given the mark %q", got)
				}
				r.x.turn.Lock()
				open := r.x.sessionMark()
				r.x.turn.Unlock()
				for _, of := range []string{before, open} {
					request := r.request("A")
					request.Opts[sessionSwapOfOption] = of
					if got := r.x.engineStart("xray", request); got != glitchCoreResultReplace {
						t.Errorf("a change of %s = %d, want %d", of, got, glitchCoreResultReplace)
					}
				}
			})
			if got := r.x.engineStart("xray", r.request("B")); got != glitchCoreResultSuccess {
				t.Fatalf("change = %d", got)
			}
			r.events.waitFor(t, swapSwitched, 1)
			for _, event := range r.events.all() {
				if strings.HasPrefix(event, swapFailed) {
					t.Errorf("the open change was ended: %v", r.events.all())
				}
			}
			r.requireCarries(t, "B")
		})
	}
}

// A mark is of one session: neither a stop nor the next start keeps it.
func TestSessionChange_OfANamedSessionThatEnded(t *testing.T) {
	x := new(CoreController)
	t.Cleanup(x.closeCurrent)
	disconnected := make(chan struct{}, 2)
	mark := markedSessions(t, func(code int32, _ string) {
		if code == EngineDisconnected {
			disconnected <- struct{}{}
		}
	})
	change := func(of string) int32 {
		return x.refuseChange("xray", map[string]string{sessionSwapIDOption: "named", sessionSwapOfOption: of}, "invalid")
	}
	var earlier string
	for range 2 {
		x.finishStart(x.standIn("xray", x.sessionGen.Load()), nil)
		running := mark()
		if running == "" || running == earlier {
			t.Fatalf("Connected gave the mark %q after %q", running, earlier)
		}
		if got := change(earlier); got != glitchCoreResultReplace {
			t.Errorf("a change of the session before = %d", got)
		}
		x.stopSession("xray")
		if got := change(running); got != glitchCoreResultReplace {
			t.Errorf("a change of the stopped session = %d", got)
		}
		<-disconnected
		earlier = running
	}
	if x.lastSwap != nil {
		t.Errorf("a change was recorded: %+v", x.lastSwap)
	}
}

// A lost tunnel ends the session a mark names, from before it is closed.
func TestSessionChange_OfANamedSessionThatLostItsTunnel(t *testing.T) {
	heard := recordReplay(t)
	table := useRouteTable(t, readWhole)
	x := watchedController(t)
	x.turn.Lock()
	named := map[string]string{sessionSwapIDOption: "named", sessionSwapOfOption: x.sessionMark()}
	x.turn.Unlock()
	refuses := func(when string) {
		if got := x.refuseChange("mihomo", named, "invalid"); got != glitchCoreResultReplace {
			t.Errorf("a change %s = %d", when, got)
		}
	}
	x.current.Load().run = closingRun(func() { refuses("while the tunnel closes") })
	table.then(readMissing)
	heard.require(t, heardTunnelLost)
	x.settled()
	refuses("after the loss")
	x.finishStart(x.standIn("mihomo", x.sessionGen.Load()), nil)
	refuses("under the next session")
	heard.require(t, heardTunnelLost, "501 [mihomo] Connected", "511 mihomo")
	if x.lastSwap != nil {
		t.Errorf("a change was recorded: %+v", x.lastSwap)
	}
}

// The core gives a session's mark with each 510 and 511 after which a change of
// that session would be taken, and with no other.
func TestSessionMark_IsGivenOnlyWhileItCanBeUsed(t *testing.T) {
	r := newChangeRig(t, "xray")
	var mu sync.Mutex
	var heard []string
	setStatusSink(func(code int32, raw string) {
		if code == SessionSwapEvent || code == SessionSnapshotEvent {
			var event struct {
				Phase, Reason, Engine, SwapOf string
				Open, Last                    map[string]any
			}
			if err := json.Unmarshal([]byte(raw), &event); err != nil {
				t.Error(err)
			}
			for _, change := range []map[string]any{event.Open, event.Last} {
				if _, given := change["swapOf"]; given {
					t.Errorf("an earlier event is repeated with its mark: %s", raw)
				}
			}
			what := strings.TrimSpace(event.Phase + " " + event.Reason)
			if code == SessionSnapshotEvent {
				what = strings.TrimSpace("session " + event.Engine)
			}
			if event.SwapOf != "" {
				what += " +"
				if want := r.x.sessionMark(); event.SwapOf != want { // the event is sent under turn
					t.Errorf("%s: the mark is %q, want %q", what, event.SwapOf, want)
				}
			}
			mu.Lock()
			heard = append(heard, what)
			mu.Unlock()
		}
		r.events.take(code, raw)
	})
	want := func(events ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(heard, events) {
			t.Errorf("heard %q, want %q", heard, events)
		}
		heard = nil
		r.events.forget()
	}
	start := func(request EngineStartRequest, answer int32) {
		t.Helper()
		if got := r.x.engineStart("xray", request); got != answer {
			t.Fatalf("the answer is %d, want %d", got, answer)
		}
	}
	r.x.replaySession()
	want("session xray +")

	refused := r.request("B")
	refused.Opts["routingTiers"] = "null"
	start(refused, glitchCoreResultError)
	want("switching", "failed start +")

	broken := r.request("B")
	broken.Config = "nonsense://new"
	start(broken, glitchCoreResultSuccess)
	r.events.waitFor(t, swapFailed, 1)
	want("switching", "failed start +")

	atStep(t, "prepared", func() {
		start(r.request("B"), glitchCoreResultSuccess)
		r.x.replaySession()
	})
	start(r.request("A"), glitchCoreResultSuccess)
	r.events.waitFor(t, swapSwitched, 1)
	want("switching", "failed superseded", "switching", "switching", "session xray", "switched +")
	r.x.replaySession()
	want("session xray +")

	atStep(t, "stopped", func() { r.x.current.Load().links = []string{"nonsense://old"} })
	start(broken, glitchCoreResultSuccess)
	r.events.waitFor(t, "502", 1)
	want("switching", "failed restore")
	r.x.replaySession()
	want("session")
}

// Connected is followed by the session's snapshot. Its state comes again only
// for a replay that is owed.
func TestSessionSnapshot_FollowsConnected(t *testing.T) {
	for _, owed := range []bool{false, true} {
		t.Run(fmt.Sprintf("a replay owed %v", owed), func(t *testing.T) {
			x := new(CoreController)
			t.Cleanup(x.closeCurrent)
			var codes []int32
			setStatusSink(func(code int32, _ string) {
				if code == EngineConnected || code == ServerEvent || code == SessionSnapshotEvent {
					codes = append(codes, code)
				}
			})
			t.Cleanup(func() { setStatusSink(nil) })
			s := x.standIn("xray", 0)
			s.serverSelJSON.Store("{}")
			want := []int32{EngineConnected, SessionSnapshotEvent}
			if owed {
				x.replaySession()
				want = []int32{EngineConnected, ServerEvent, SessionSnapshotEvent}
			}
			x.finishStart(s, nil)
			if !slices.Equal(codes, want) {
				t.Fatalf("events %v, want %v", codes, want)
			}
		})
	}
}

// A start of the session already running gives its mark, and names the change
// under way.
func TestSessionSnapshot_FollowsAlreadyRunning(t *testing.T) {
	for _, open := range []bool{false, true} {
		t.Run(fmt.Sprintf("a change under way %v", open), func(t *testing.T) {
			x := new(CoreController)
			t.Cleanup(x.closeCurrent)
			t.Cleanup(x.stopStats)
			s := x.standIn("xray", 0)
			s.connectedAtUnixMs.Store(1)
			s.serverSelJSON.Store("{}")
			x.swapRevision = 4
			if open {
				x.change = &sessionChange{id: "open", engine: "mihomo", from: "xray"}
				x.emitSessionSwap(x.change.event(swapSwitching, "", ""))
			}
			var codes []int32
			var snapshot sessionSnapshot
			setStatusSink(func(code int32, raw string) {
				if code == StatsEvent {
					return
				}
				codes = append(codes, code)
				if code == SessionSnapshotEvent {
					if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
						t.Error(err)
					}
				}
			})
			t.Cleanup(func() { setStatusSink(nil) })
			if got := x.replyAlreadyRunning(s, 0); got != glitchCoreResultSuccess {
				t.Fatalf("start = %d", got)
			}
			setStatusSink(nil)
			if want := []int32{EngineAlreadyRunning, EngineConnected, ServerEvent, SessionSnapshotEvent}; !slices.Equal(codes, want) {
				t.Fatalf("events %v, want %v", codes, want)
			}
			if snapshot.Engine != "xray" || snapshot.Instance != x.swapSource() || snapshot.Revision != x.swapRevision ||
				(snapshot.Open != nil) != open || open && *snapshot.Open != x.change.opening {
				t.Fatalf("snapshot %+v", snapshot)
			}
			x.change = nil
		})
	}
}

// The numbers a client reads are one session's: its bytes, from nothing, and
// its time.
func TestSessionChange_NumbersAreOneSessions(t *testing.T) {
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			r := newChangeRig(t, pair[0], pair[1])
			old, err := r.dial(netip.AddrPortFrom(changeTestProxied, 4000))
			if err != nil {
				t.Fatal(err)
			}
			defer old.Close()
			if _, _, err := askAnswering(old, strings.Repeat("o", 400)); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the first session's bytes", func() bool { rx, tx, _ := r.x.readEngineTraffic(); return rx >= 400 && tx >= 400 })
			before := r.x.current.Load()
			before.connectedAtUnixMs.Add(-int64(time.Hour / time.Millisecond))

			r.change(t, pair[1], "B")
			requireChangeClosedTCP(t, old)
			time.Sleep(50 * time.Millisecond)
			// xray counts the probe of the link, some hundred bytes, as proxied too.
			if rx, tx, _ := r.x.readEngineTraffic(); rx >= 400 || tx >= 400 {
				t.Errorf("the new session reads %d down, %d up before it carried anything", rx, tx)
			}
			if lasted := time.Since(time.UnixMilli(r.x.current.Load().connectedAtUnixMs.Load())); lasted > time.Minute {
				t.Errorf("the new session has lasted %v", lasted)
			}
			r.requireCarries(t, "B")
			waitFor(t, "the new session's bytes", func() bool { rx, tx, _ := r.x.readEngineTraffic(); return rx > 0 && tx > 0 })
		})
	}
}

// Up to the moment a client hears of the switch its numbers are the old
// session's, and from there on the new one's.
func TestSessionChange_TheStatsTurnWithTheSwitch(t *testing.T) {
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			r := newChangeRig(t, pair[0], pair[1])
			conn, err := r.dial(netip.AddrPortFrom(changeTestProxied, 4000))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			for range 20 {
				if _, _, err := askAnswering(conn, strings.Repeat("o", 400)); err != nil {
					t.Fatal(err)
				}
			}
			waitFor(t, "the first session's bytes", func() bool { rx, _, _ := r.x.readEngineTraffic(); return rx >= 8000 })
			r.x.current.Load().connectedAtUnixMs.Add(-int64(time.Hour / time.Millisecond))
			var switched atomic.Bool
			var wrong, after atomic.Int32
			setStatusSink(func(code int32, message string) {
				r.events.take(code, message)
				if code == SessionSwapEvent && strings.Contains(message, swapSwitched) {
					switched.Store(true)
				}
				if code == StatsEvent {
					var stats struct{ Rx, DurationMs int }
					_ = json.Unmarshal([]byte(message), &stats)
					if switched.Load() {
						after.Add(1)
					}
					if switched.Load() != (stats.Rx < 8000) || switched.Load() != (stats.DurationMs < 3_600_000) {
						wrong.Add(1)
					}
				}
			})
			r.x.startStats(100 * time.Microsecond)
			time.Sleep(50 * time.Millisecond)
			r.change(t, pair[1], "B")
			waitFor(t, "numbers of the new session", func() bool { return after.Load() > 5 })
			if wrong.Load() != 0 {
				t.Errorf("%d readings were the other session's", wrong.Load())
			}
		})
	}
}

func TestSessionChange_XrayNeedsAPlatformTunnelOutsideWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows xray supports the core-owned adapter")
	}
	x := &CoreController{}
	x.standIn("mihomo", 0).connectedAtUnixMs.Store(1)
	life := recordLifecycle(t)
	request := EngineStartRequest{Opts: map[string]string{sessionSwapOption: "1", sessionSwapIDOption: "linux"}}
	if got := x.engineStart("xray", request); got != glitchCoreResultReplace {
		t.Fatalf("changing to xray on the core-owned adapter returned %d", got)
	}
	if x.activeEngineID() != "mihomo" || len(life.snapshot()) != 0 || x.change != nil {
		t.Fatal("the refusal changed the running session")
	}
}

func TestSessionReplay_WaitsForTheLifecycleToSettle(t *testing.T) {
	x := new(CoreController)
	s := x.standIn("xray", 0)
	type event struct {
		code   int32
		engine string
	}
	events := make(chan event, 10)
	setStatusSink(func(code int32, raw string) {
		switch code {
		case EngineConnected, EngineError, EngineDisconnecting, EngineDisconnected:
			events <- event{code: code}
		case SessionSnapshotEvent:
			var snapshot sessionSnapshot
			if err := json.Unmarshal([]byte(raw), &snapshot); err != nil || snapshot.Instance == "" {
				t.Errorf("malformed snapshot: %s, %v", raw, err)
			}
			events <- event{code: code, engine: snapshot.Engine}
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	t.Cleanup(x.closeCurrent)
	want := func(code int32, engine string) {
		t.Helper()
		select {
		case got := <-events:
			if got != (event{code: code, engine: engine}) {
				t.Fatalf("event = %+v, want %d engine %q", got, code, engine)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("missing event %d engine %q", code, engine)
		}
	}
	x.replaySession()
	x.finishStart(s, nil)
	want(EngineConnected, "")
	want(SessionSnapshotEvent, "xray")
	x.coreMutex.Lock()
	x.stopSession("xray")
	x.replaySession()
	x.coreMutex.Unlock()
	want(EngineDisconnecting, "")
	want(EngineDisconnecting, "")
	want(EngineDisconnected, "")
	want(SessionSnapshotEvent, "")

	start := engineStart{engine: "xray", mark: x.sessionGen.Load()}
	x.starts.begin(start)
	defer x.starts.end(start)
	x.replaySession()
	x.coreMutex.Lock()
	x.reportFailedStart(&engineSession{engine: "xray", mark: start.mark}, errors.New("test failed start"))
	x.coreMutex.Unlock()
	want(EngineError, "")
	want(SessionSnapshotEvent, "")
	if len(events) != 0 {
		t.Fatal("replay emitted an extra lifecycle or snapshot event")
	}
}

// A start can end without a word of its own, on the engine it found running.
func TestSessionReplay_OfAStartThatEndsInSilence(t *testing.T) {
	x := new(CoreController)
	attached := recordReplay(t)
	_, _, done, err := x.beginStart(engineStart{engine: "xray"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	x.replaySession()
	done()
	attached.require(t, "500 [Xray] Connecting", "500 [Xray] Connecting", "511 ")
}

// A client that attaches during a start hears connecting, and then how the
// start ended. One that attaches once the start is stopped hears of the stop.
func TestSessionReplay_DuringAStart(t *testing.T) {
	stop := func(x *CoreController) { x.stopSession("xray") }
	failure := errors.New("test failed start")
	up := []string{"501 [Xray] Connected", "511 xray"}
	failed := []string{"502 [Xray] Failed to start: test failed start", "511 "}
	stopped := []string{"503 [Xray] Disconnecting", "504 [Xray] Disconnected", "511 "}
	for _, test := range []struct {
		name      string
		launching bool
		stop      func(*CoreController)
		// The client attaches once the start is stopped and has not returned.
		late    bool
		failure error
		end     []string
	}{
		{name: "waiting, comes up", end: up},
		{name: "waiting, fails", failure: failure, end: failed},
		{name: "waiting, is stopped", stop: stop, end: stopped},
		{name: "waiting, was stopped", stop: stop, late: true, end: stopped},
		{name: "launching, comes up", launching: true, end: up},
		{name: "launching, fails", launching: true, failure: failure, end: failed},
		{name: "launching, is stopped", launching: true, stop: stop, end: stopped},
		{name: "launching, was stopped", launching: true, stop: stop, late: true, end: stopped},
	} {
		t.Run(test.name, func(t *testing.T) {
			x := new(CoreController)
			t.Cleanup(x.closeCurrent)
			launching, launched := make(chan struct{}), make(chan struct{})
			finishLaunch := sync.OnceFunc(func() { close(launched) })
			t.Cleanup(finishLaunch)
			release := holdStarts(t, "xray")
			letStartGo := sync.OnceFunc(func() { release(0) })
			t.Cleanup(letStartGo)

			links := func(string) ([]string, error) { return nil, nil }
			launch := func(s *engineSession, _ *tunCopy) error {
				s.run = idleRun{}
				x.current.Store(s)
				close(launching)
				<-launched
				if test.failure != nil {
					x.current.Store(nil)
				}
				return test.failure
			}
			if got := x.startSession("xray", EngineStartRequest{}, links, launch); got != glitchCoreResultSuccess {
				t.Fatalf("start = %d", got)
			}
			if test.launching {
				letStartGo()
				<-launching
			}

			want := append([]string{"500 [Xray] Connecting"}, test.end...)
			if test.late {
				test.stop(x)
				want = test.end
			}
			attached := recordReplay(t)
			if !x.replaySession() {
				t.Fatal("the replay did not see the engine that is starting")
			}
			if test.stop != nil && !test.late {
				test.stop(x)
			}
			letStartGo()
			finishLaunch()
			attached.require(t, want...)
		})
	}
}

// The session before it can still be closing when a start is replayed.
func TestSessionReplay_StartBehindAClosingSession(t *testing.T) {
	x := new(CoreController)
	x.standIn("xray", 0).connectedAtUnixMs.Store(1)
	t.Cleanup(x.closeCurrent)
	x.sessionGen.Store(1)
	x.stopping, x.stoppingLabel = 1, "Xray"
	start := engineStart{engine: "mihomo", mark: 1}
	x.starts.begin(start)
	defer x.starts.end(start)
	attached := recordLifecycle(t)
	x.replaySession()
	if got := attached.snapshot(); !slices.Equal(got, []int32{EngineConnecting}) {
		t.Fatalf("lifecycle %v, want connecting", got)
	}
}

// A failed start is counted until its goroutine returns, and owes nothing.
func TestSessionReplay_AfterAReportedFailure(t *testing.T) {
	x := new(CoreController)
	start := engineStart{engine: "xray"}
	x.starts.begin(start)
	defer x.starts.end(start)
	x.reportFailedStart(&engineSession{engine: "xray"}, errors.New("test failed start"))
	attached := recordReplay(t)
	if x.replaySession() {
		t.Fatal("the replay counted the failed start as a session")
	}
	attached.require(t, "511 ")
}

// The snapshot a stop owes comes even when a start after it, which was to
// report, has failed already.
func TestSessionReplay_StopLeftToAStartThatFailed(t *testing.T) {
	x := new(CoreController)
	x.stopping, x.stoppingLabel = 1, "Xray"
	x.sessionGen.Store(1)
	start := engineStart{engine: "xray", mark: 1}
	x.starts.begin(start)
	defer x.starts.end(start)
	x.reportFailedStart(&engineSession{engine: "xray", mark: 1}, errors.New("test failed start"))
	attached := recordReplay(t)
	if !x.replaySession() {
		t.Fatal("the replay did not see the stop")
	}
	x.reportDisconnected("Xray", 1)
	attached.require(t, "503 [Xray] Disconnecting", "511 ")
}

func TestSessionChange_RequiresConnected(t *testing.T) {
	x := &CoreController{}
	s := x.standIn("xray", 0)
	life := recordLifecycle(t)
	if got := x.refuseChange("xray", map[string]string{sessionSwapIDOption: "early"}, "invalid"); got != glitchCoreResultReplace {
		t.Fatalf("change before Connected returned %d", got)
	}
	x.replaySession()
	x.replyAlreadyRunning(s, 0)
	s.connectedAtUnixMs.Store(1)
	for _, id := range []string{"", "two words", strings.Repeat("a", 65)} {
		if got := x.refuseChange("xray", map[string]string{sessionSwapIDOption: id}, "invalid"); got != glitchCoreResultReplace {
			t.Fatalf("change with id %q returned %d", id, got)
		}
	}
	x.coreMutex.Lock()
	x.stopSession("xray")
	x.replaySession()
	x.replyAlreadyRunning(s, 0)
	x.coreMutex.Unlock()
	life.waitFor(t, EngineDisconnected, 1)
	if got := life.snapshot(); !slices.Equal(got, []int32{EngineDisconnecting, EngineDisconnecting, EngineDisconnected}) {
		t.Fatalf("lifecycle during start and stop: %v", got)
	}
}

func TestSessionChange_Identity(t *testing.T) {
	r := newChangeRig(t, "xray")
	events := make(chan sessionSwapEvent, 8)
	snapshots := make(chan sessionSnapshot, 3)
	setStatusSink(func(code int32, raw string) {
		switch code {
		case SessionSwapEvent:
			var event sessionSwapEvent
			if err := json.Unmarshal([]byte(raw), &event); err != nil {
				t.Error(err)
			}
			events <- event
		case SessionSnapshotEvent:
			var snapshot sessionSnapshot
			if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
				t.Error(err)
			}
			snapshots <- snapshot
		}
		r.events.take(code, raw)
	})
	first, second := r.request("A"), r.request("B")
	atStep(t, "prepared", func() {
		if got := r.x.engineStart("xray", second); got != glitchCoreResultSuccess {
			t.Errorf("second change returned %d", got)
		}
		r.x.replaySession()
	})
	if got := r.x.engineStart("xray", first); got != glitchCoreResultSuccess {
		t.Fatalf("first change returned %d", got)
	}
	r.events.waitFor(t, swapSwitched, 1)
	r.x.replaySession()
	waitFor(t, "two replay snapshots", func() bool { return len(snapshots) >= 2 })
	// The replay of a change that ended has no mark in it.
	if len(events) != 5 {
		t.Fatalf("got %d swap events, want 5", len(events))
	}
	a, superseded, b, replay, switched := <-events, <-events, <-events, <-events, <-events
	if a.ID != first.Opts[sessionSwapIDOption] || superseded.ID != a.ID || superseded.Reason != swapSuperseded ||
		b.ID != second.Opts[sessionSwapIDOption] || b != replay || switched.ID != b.ID || switched.Phase != swapSwitched ||
		!(a.Revision < superseded.Revision && superseded.Revision < b.Revision && b.Revision < switched.Revision) {
		t.Fatalf("changes: %+v %+v %+v %+v %+v", a, superseded, b, replay, switched)
	}
	during, after := <-snapshots, <-snapshots
	switched.SwapOf = ""
	if during.Engine != "xray" || during.Open == nil || *during.Open != b || during.Last == nil || *during.Last != superseded ||
		during.Instance == "" || during.Instance != b.Instance || during.Revision != b.Revision ||
		after.Engine != "xray" || after.Open != nil || after.Last == nil || *after.Last != switched ||
		after.Instance != during.Instance || after.Revision != switched.Revision {
		t.Fatalf("replay: %+v then %+v", during, after)
	}
}

func TestSessionChange_RestoreFailure(t *testing.T) {
	r := newChangeRig(t, "xray")
	r.events.forget()
	errorStatus := make(chan string, 1)
	setStatusSink(func(code int32, raw string) {
		if code == EngineError {
			errorStatus <- raw
		}
		r.events.take(code, raw)
	})
	atStep(t, "stopped", func() {
		r.x.current.Load().links = []string{"nonsense://old"}
	})
	request := r.request("B")
	request.Config = "nonsense://new"
	if got := r.x.engineStart("xray", request); got != glitchCoreResultSuccess {
		t.Fatalf("change returned %d", got)
	}
	r.events.waitFor(t, "502", 1)
	r.requireNothingLeft(t)
	if r.x.activeEngineID() != "" || r.x.statsTicker != nil {
		t.Fatal("the ended engine or its stats still run")
	}
	snapshots := make(chan sessionSnapshot, 1)
	setStatusSink(func(code int32, raw string) {
		if code == SessionSnapshotEvent {
			var snapshot sessionSnapshot
			if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
				t.Error(err)
			}
			snapshots <- snapshot
		}
		r.events.take(code, raw)
	})
	if r.x.replaySession() {
		t.Fatal("the failed restoration was replayed as a running session")
	}
	waitFor(t, "empty replay", func() bool { return len(snapshots) != 0 })
	snapshot := <-snapshots
	if snapshot.Engine != "" || snapshot.Open != nil || snapshot.Last == nil ||
		snapshot.Last.ID != request.Opts[sessionSwapIDOption] || snapshot.Last.Reason != swapFailedRestore {
		t.Fatalf("replay after a failed restoration: %+v", snapshot)
	}
	wantStatus := snapshot.Last.Text
	if wantStatus == "" {
		t.Fatal("the terminal replay lost the restore error")
	}
	if runtime.GOOS == "android" {
		wantStatus = androidTerminalSwapStatus
	}
	if got := <-errorStatus; got != wantStatus {
		t.Errorf("502 payload = %q, want %q", got, wantStatus)
	}
	r.requireEvents(t, "switching xray>xray", "failed xray>xray restore", "502")

	// A new start can itself fail before Connected. Its pending replay must
	// no longer describe the session that lost its tunnel.
	links := func(string) ([]string, error) { return nil, nil }
	launch := func(*engineSession, *tunCopy) error {
		r.x.replaySession()
		return errors.New("fresh start failed")
	}
	if got := r.x.startSession("xray", EngineStartRequest{}, links, launch); got != glitchCoreResultSuccess {
		t.Fatalf("fresh start returned %d", got)
	}
	waitFor(t, "replay after fresh start failed", func() bool { return len(snapshots) != 0 })
	next := <-snapshots
	if next.Instance != snapshot.Instance || next.Revision <= snapshot.Revision ||
		next.Engine != "" || next.Last != nil || next.Open != nil {
		t.Fatalf("fresh start inherited an earlier change: %+v", next)
	}
	r.requireNothingLeft(t)
}

type heldReaderTun struct {
	tun.Tun
	closing chan struct{}
	release chan struct{}
}

func (t heldReaderTun) Close() error {
	close(t.closing)
	<-t.release
	return t.Tun.Close()
}

func TestSessionChange_RestoreFailureWithHeldReader(t *testing.T) {
	for _, stop := range []bool{false, true} {
		t.Run(fmt.Sprintf("stop=%t", stop), func(t *testing.T) {
			r := newChangeRig(t, "xray")
			r.events.forget()
			snapshots := make(chan sessionSnapshot, 1)
			setStatusSink(func(code int32, raw string) {
				if code == SessionSnapshotEvent {
					var snapshot sessionSnapshot
					if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
						t.Error(err)
					}
					snapshots <- snapshot
				}
				r.events.take(code, raw)
			})
			previous := tunnelCloseWait
			tunnelCloseWait = 20 * time.Millisecond
			t.Cleanup(func() { tunnelCloseWait = previous })

			closing, release := make(chan struct{}), make(chan struct{})
			releaseReader := sync.OnceFunc(func() { close(release) })
			t.Cleanup(releaseReader)
			atStep(t, "stopped", func() {
				r.x.current.Load().links = []string{"nonsense://old"}
				r.x.tunnel.device = heldReaderTun{Tun: r.x.tunnel.device, closing: closing, release: release}
			})
			request := r.request("B")
			request.Config = "nonsense://new"
			terminal := make(chan string, 1)
			finishSessionGuard = func(id string) { terminal <- id }
			t.Cleanup(func() { finishSessionGuard = nil })
			if got := r.x.engineStart("xray", request); got != glitchCoreResultSuccess {
				t.Fatalf("change returned %d", got)
			}
			select {
			case <-closing:
			case <-time.After(5 * time.Second):
				t.Fatal("rollback did not try closing the TUN")
			}
			r.x.turn.Lock()
			named := map[string]string{sessionSwapIDOption: "named", sessionSwapOfOption: r.x.sessionMark()}
			r.x.turn.Unlock()
			refusesNamed := func() {
				t.Helper()
				if got := r.x.refuseChange("xray", named, "invalid"); got != glitchCoreResultReplace {
					t.Fatalf("a change of the session that is ending = %d", got)
				}
			}
			refusesNamed()
			r.x.replaySession()
			r.requireEvents(t, "switching xray>xray")
			if len(snapshots) != 0 {
				t.Fatal("replay claimed a settled state while the reader was held")
			}
			if got := r.x.engineStart("xray", EngineStartRequest{}); got != glitchCoreResultError {
				t.Fatalf("start during rollback teardown = %d, want refusal", got)
			}
			r.requireEvents(t, "switching xray>xray")

			if stop {
				answered := make(chan int32, 1)
				go func() { answered <- r.x.engineStop("xray") }()
				select {
				case got := <-answered:
					if got != glitchCoreResultSuccess {
						t.Fatalf("stop returned %d", got)
					}
				case <-time.After(time.Second):
					t.Fatal("Stop was blocked by rollback")
				}
				r.events.waitFor(t, "504", 1)
				r.requireEvents(t, "switching xray>xray", "503", "504")
			} else {
				time.Sleep(5 * tunnelCloseWait)
				r.requireEvents(t, "switching xray>xray")
			}
			if len(terminal) != 0 {
				t.Fatal("platform cleanup ran before the reader closed")
			}

			releaseReader()
			select {
			case <-r.x.tunClosed:
			case <-time.After(5 * time.Second):
				t.Fatal("the tunnel did not close")
			}
			if !stop {
				r.events.waitFor(t, "502", 1)
				r.requireEvents(t, "switching xray>xray", "failed xray>xray restore", "502")
			}
			select {
			case snapshot := <-snapshots:
				if snapshot.Engine != "" || snapshot.Open != nil || stop && snapshot.Last != nil ||
					!stop && (snapshot.Last == nil || snapshot.Last.Reason != swapFailedRestore) {
					t.Fatalf("replay after teardown: %+v", snapshot)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("missing settled replay after teardown")
			}
			heard := r.events.all()
			refusesNamed()
			r.requireEvents(t, heard...)
			r.requireNothingLeft(t)
			if !stop {
				select {
				case id := <-terminal:
					if id != request.Opts[sessionSwapIDOption] {
						t.Fatalf("platform cleanup was for %q", id)
					}
				default:
					t.Fatal("failed rollback did not schedule platform cleanup")
				}
			} else if len(terminal) != 0 {
				t.Fatal("platform cleanup duplicated the explicit Stop")
			}
		})
	}
}

// A client that attaches during a change gets the session that runs, and then
// the change under way.
func TestSessionChange_IsReplayed(t *testing.T) {
	r := newChangeRig(t, "xray")
	atStep(t, "prepared", func() {
		r.events.forget()
		r.x.replaySession()
	})
	r.change(t, "xray", "B")
	r.requireEvents(t, "501", r.server("A"), "switching xray>xray", r.server("B"), "switched xray>xray")
}

// A hold asked for before the caller knew that the session would change under a
// standing tunnel ends with the change, whichever way it goes.
func TestSessionChange_EndsAHoldAskedForBeforeIt(t *testing.T) {
	for name, config := range map[string]string{"switched": "", "failed": "nonsense://x"} {
		t.Run(name, func(t *testing.T) {
			r := newChangeRig(t, "xray")
			f := useFakeReplaceFilters(t)
			askReplaceHold(t, 30)
			request := r.request("B")
			if config != "" {
				request.Config = config
			}
			if result := r.x.engineStart("xray", request); result != glitchCoreResultSuccess {
				t.Fatalf("change = %d", result)
			}
			r.events.waitFor(t, name, 1)
			waitFor(t, "the hold to end", func() bool { return !f.holds() })
		})
	}
	t.Run("stopped", func(t *testing.T) {
		r := newChangeRig(t, "xray")
		filters := useFakeReplaceFilters(t)
		askReplaceHold(t, 30)
		atStep(t, "stopped", func() {
			if result := r.x.engineStop("xray"); result != glitchCoreResultSuccess {
				t.Errorf("stop returned %d", result)
			}
		})
		if result := r.x.engineStart("xray", r.request("B")); result != glitchCoreResultSuccess {
			t.Fatalf("change returned %d", result)
		}
		r.events.waitFor(t, "504", 1)
		if filters.holds() {
			t.Error("the hold survived the stop")
		}
	})
}

func TestSessionChange_WaitsForTheOldEngineToClose(t *testing.T) {
	release := make(chan struct{})
	closing := make(chan struct{})
	closeReal := closeXrayInstance
	closeXrayInstance = func(inst *xrayCore.Instance) error {
		close(closing)
		<-release
		return closeReal(inst)
	}
	t.Cleanup(func() { closeXrayInstance = closeReal })
	r := newChangeRig(t, "xray")
	released := false
	t.Cleanup(func() {
		if !released {
			close(release)
		}
	})
	r.events.forget()
	if result := r.x.engineStart("xray", r.request("B")); result != glitchCoreResultSuccess {
		t.Fatalf("change = %d", result)
	}
	select {
	case <-closing:
	case <-time.After(5 * time.Second):
		t.Fatal("the old engine was not closed")
	}
	r.requireEvents(t, "switching xray>xray")
	if result := r.x.engineStop("xray"); result != glitchCoreResultSuccess {
		t.Fatalf("stop = %d", result)
	}
	r.events.waitFor(t, "503", 1)
	r.requireEvents(t, "switching xray>xray", "503")
	close(release)
	released = true
	r.events.waitFor(t, "504", 1)
	r.requireEvents(t, "switching xray>xray", "503", "504")
	r.requireNothingLeft(t)
}

// Repeated changes should leave the same number of engines and goroutines.
func TestSessionChange_LeavesNothingBehind(t *testing.T) {
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			r := newChangeRig(t, pair[0], pair[1])
			settled := func() (goroutines int, heap uint64) {
				time.Sleep(1500 * time.Millisecond)
				runtime.GC()
				runtime.GC()
				var memory runtime.MemStats
				runtime.ReadMemStats(&memory)
				return runtime.NumGoroutine(), memory.HeapAlloc
			}
			changes := func(n int) {
				for i := range n {
					r.change(t, pair[(i+1)%2], []string{"B", "A"}[i%2])
					r.requireCarries(t, []string{"B", "A"}[i%2])
				}
			}
			changes(4)
			goroutinesBefore, heapBefore := settled()
			changes(changeRounds())
			goroutines, heap := settled()
			t.Logf("goroutines %d to %d, heap %d to %d KB", goroutinesBefore, goroutines, heapBefore>>10, heap>>10)
			if goroutines > goroutinesBefore+10 {
				t.Errorf("goroutines grew from %d to %d", goroutinesBefore, goroutines)
			}
			if heap > heapBefore+4<<20 {
				t.Errorf("the heap grew from %d to %d KB", heapBefore>>10, heap>>10)
			}
		})
	}
}

func TestSessionChange_EndsWithALostTunnel(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only Windows' routes are watched")
	}
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			table := useRouteTable(t, readWhole)
			r := newChangeRig(t, engine)
			r.events.forget()
			useFakeReplaceFilters(t)
			askReplaceHold(t, 30)
			asked, release := make(chan struct{}), make(chan struct{})
			atStep(t, "asked", func() { close(asked); <-release })
			if got := r.x.engineStart(engine, r.request("B")); got != glitchCoreResultSuccess {
				t.Fatalf("change = %d", got)
			}
			<-asked
			table.then(readMissing)
			r.events.waitFor(t, "502", 1)
			close(release)
			waitFor(t, "the change to give up", func() bool {
				return !r.x.starts.any(func(engineStart) bool { return true })
			})
			r.requireEvents(t, "switching "+engine+">"+engine, "502")
			r.requireNothingLeft(t)
		})
	}
}

func TestAChangeOfServerActsOnOlderFlowsNoMore(t *testing.T) {
	acts, lifts := countOlderActs(t, nil)
	r := newChangeRig(t, "xray", "xray")
	r.change(t, "xray", "B")
	r.requireCarries(t, "B")
	if *acts != 1 || *lifts != 0 {
		t.Errorf("%d acts and %d lifts after the change, want 1 and 0", *acts, *lifts)
	}
	r.x.closeCurrent()
	if *lifts != 1 {
		t.Errorf("%d lifts after the end, want 1", *lifts)
	}
}
