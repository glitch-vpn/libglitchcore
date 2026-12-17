//go:build with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	if retired := x.retired.snapshot(); len(retired) != 0 {
		t.Errorf("%d earlier sessions are left", len(retired))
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

// Everything the request can get wrong leaves the session as it was, its flows
// and its numbers with it, and says why once.
func TestSessionChange_ThatCannotStartLeavesTheSession(t *testing.T) {
	for _, pair := range changePairs {
		for name, spoil := range map[string]func(*EngineStartRequest){
			"options":  func(req *EngineStartRequest) { req.Opts["routingTiers"] = "null" },
			"server":   func(req *EngineStartRequest) { req.Config = "nonsense://x" },
			"geo list": func(req *EngineStartRequest) { req.Opts["routingTiers"] = `[{"direct":["geosite:no-such-list"]}]` },
			"geo folder": func(req *EngineStartRequest) {
				req.Opts["geoAssetsDir"] = req.Opts["geoAssetsDir"] + "-missing"
				req.Opts["routingTiers"] = `[{"direct":["geoip:ru"]}]`
			},
			"empty config": func(req *EngineStartRequest) { req.Config = "" },
		} {
			t.Run(pair[0]+" to "+pair[1]+"/"+name, func(t *testing.T) {
				r := newChangeRig(t, pair[0], pair[1])
				r.change(t, pair[0], "A")
				r.events.forget()
				session := r.x.current.Load()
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
				if r.x.current.Load() != session || session.over.Load() || session.connectedAtUnixMs.Load() == 0 {
					t.Error("the session is another, over, or has lost its start")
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
		for _, step := range []string{"asked", "preparing", "prepared", "switched"} {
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

// The last server asked for is the one the session ends on, however many were
// asked for before it and whatever each of them had come to: the ones it
// overtook are ended before it begins.
func TestSessionChange_TheLastOneWins(t *testing.T) {
	for _, step := range []string{"asked", "preparing", "prepared"} {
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
	t.Run("ten at once", func(t *testing.T) {
		shortDrain(t, 100*time.Millisecond)
		r := newChangeRig(t, "xray", "mihomo")
		r.events.forget()
		for i := range 10 {
			if result := r.x.engineStart([]string{"mihomo", "xray"}[i%2], r.request([]string{"A", "B"}[i%2])); result != glitchCoreResultSuccess {
				t.Fatalf("change %d = %d", i, result)
			}
		}
		waitFor(t, "the changes to return", func() bool { return !r.x.starts.any(func(engineStart) bool { return true }) })
		began, open := 0, ""
		for _, event := range r.events.all() {
			switch phase, way, _ := strings.Cut(event, " "); phase {
			case swapSwitching:
				if open != "" {
					t.Errorf("%s began before %s ended", way, open)
				}
				began, open = began+1, way
			case swapSwitched, swapFailed:
				if way = strings.Fields(way)[0]; way != open {
					t.Errorf("%s ended while %q was under way", way, open)
				}
				open = ""
			}
		}
		all := r.events.all()
		if began != 10 || open != "" || !strings.HasPrefix(all[len(all)-1], swapSwitched) {
			t.Errorf("%d changes began, %q is open, the last event is %q", began, open, all[len(all)-1])
		}
		r.requireCarries(t, "B")
		waitFor(t, "the earlier sessions to end", func() bool { return len(r.x.retired.snapshot()) == 0 })
	})
}

// What the tunnel cannot stand through is answered as such, with nothing
// touched and nothing said.
func TestSessionChange_ThatNeedsAnotherTunnelAsksForAReplace(t *testing.T) {
	r := newChangeRig(t, "xray")
	r.events.forget()
	session := r.x.current.Load()
	for name, change := range map[string]func(*EngineStartRequest){
		"IPv6 off":             func(req *EngineStartRequest) { req.Opts["disableIPv6"] = "1" },
		"local networks":       func(req *EngineStartRequest) { req.Opts["localNetworksDirect"] = "1" },
		"a proxy":              func(req *EngineStartRequest) { req.Opts["proxyPort"] = "1080" },
		"a new interface's fd": func(req *EngineStartRequest) { req.TunFD = 99 },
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

// A direct connection goes with the drain when the rules are others: its own
// may have another way now. That holds for one of a session before the last.
func TestSessionChange_OfTheRulesEndsTheDirectConnections(t *testing.T) {
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			shortDrain(t, 200*time.Millisecond)
			r := newChangeRig(t, pair[0], pair[1])
			r.change(t, pair[0], "A")
			direct, err := r.dial(netip.AddrPortFrom(changeTestDirect, 9000))
			if err != nil {
				t.Fatal(err)
			}
			defer direct.Close()
			if _, _, err := askAnswering(direct, "open"); err != nil {
				t.Fatal(err)
			}
			r.change(t, pair[1], "B")
			time.Sleep(500 * time.Millisecond)
			if by, _, err := askAnswering(direct, "still"); err != nil || by != "direct" {
				t.Fatalf("with equal rules the direct connection was answered by %q, %v", by, err)
			}

			request := r.request("B")
			request.Opts["routingTiers"] = `[{"direct":["` + changeTestDirect.String() + `/32","192.0.2.1/32"]}]`
			if result := r.x.engineStart(pair[1], request); result != glitchCoreResultSuccess {
				t.Fatalf("change = %d", result)
			}
			waitFor(t, "the direct connection to end", func() bool {
				_ = direct.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
				_, err := direct.Read(make([]byte, 1))
				var late net.Error
				return err != nil && !(errors.As(err, &late) && late.Timeout())
			})
			waitFor(t, "the earlier sessions to end", func() bool { return len(r.x.retired.snapshot()) == 0 })
		})
	}
}

// The numbers a client reads are one session's: its bytes, from nothing, and
// its time. What the one before it still carries moves them by nothing.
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
			if _, _, err := askAnswering(old, strings.Repeat("o", 400)); err != nil {
				t.Fatalf("the connection of the session before, within the drain: %v", err)
			}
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
}

// An instance that does not close holds up nobody: the change is done, and a
// stop waits for it no longer than its limit.
func TestSessionChange_OverAnEngineThatDoesNotClose(t *testing.T) {
	shortDrain(t, 50*time.Millisecond)
	release := make(chan struct{})
	closed := make(chan struct{}, 4)
	closeReal, waitReal := closeXrayInstance, xrayCloseWait
	closeXrayInstance = func(inst *xrayCore.Instance) error {
		defer func() { closed <- struct{}{} }()
		<-release
		return closeReal(inst)
	}
	xrayCloseWait = 300 * time.Millisecond
	t.Cleanup(func() { closeXrayInstance, xrayCloseWait = closeReal, waitReal })
	r := newChangeRig(t, "xray")
	t.Cleanup(func() {
		close(release)
		<-closed // the first session's instance
		<-closed // the second one's
	})
	r.change(t, "xray", "B")
	r.requireCarries(t, "B")
	time.Sleep(100 * time.Millisecond)
	started := time.Now()
	if result := r.x.engineStop("xray"); result != glitchCoreResultSuccess {
		t.Fatalf("stop = %d", result)
	}
	r.events.waitFor(t, "504", 1)
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("the stop took %v", took)
	}
	r.requireNothingLeft(t)
}

// A hundred changes leave what one leaves: the goroutines and the memory of the
// sessions before go once they have drained.
func TestSessionChange_LeavesNothingBehind(t *testing.T) {
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			shortDrain(t, 20*time.Millisecond)
			r := newChangeRig(t, pair[0], pair[1])
			settled := func() (goroutines int, heap uint64) {
				waitFor(t, "the earlier sessions to end", func() bool { return len(r.x.retired.snapshot()) == 0 })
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
			changes(100)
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
