//go:build !service

package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

func TestServiceStartReplyCannotDisplaceANewerSubscription(t *testing.T) {
	codes := collectServiceCodes(t)
	previous := dialServiceCommand
	t.Cleanup(func() { dialServiceCommand = previous })
	serviceProcess.Store(1)
	requestRead, writeReply := make(chan struct{}), make(chan struct{})
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var command struct{ Action string }
			_ = json.NewDecoder(server).Decode(&command)
			close(requestRead)
			<-writeReply
			_, _ = io.WriteString(server, `{"ok":true}`)
		}()
		return client, 1, nil
	}
	finished := make(chan error, 1)
	go func() { finished <- serviceEngineStart("xray", EngineStartRequest{}) }()
	<-requestRead
	if !relayServiceEvents(answeringEventPipe(), 2, serviceProcessVersion.Load(), func() {}, func() {}) {
		t.Fatal("the new service did not subscribe")
	}
	close(writeReply)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if got := codes(); serviceProcess.Load() != 2 || !slices.Equal(got, []int32{ServiceGone}) {
		t.Fatalf("after a stale reply: process %d and events %v", serviceProcess.Load(), got)
	}
}

func TestSessionChange_RequiresTheServiceThatAnsweredPing(t *testing.T) {
	previous := dialServiceCommand
	t.Cleanup(func() { dialServiceCommand = previous })
	var calls uint32
	written := make(chan error, 1)
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		client, server := net.Pipe()
		calls++
		if calls == 1 {
			go func() {
				defer server.Close()
				var command struct{ Action string }
				_ = json.NewDecoder(server).Decode(&command)
				if command.Action != "ping" {
					t.Errorf("first command = %q", command.Action)
				}
				_, _ = io.WriteString(server, `{"ok":true,"data":{"sessionSwapId":true}}`)
			}()
		} else {
			go func() {
				defer server.Close()
				_, err := server.Read(make([]byte, 1))
				written <- err
			}()
		}
		return client, calls, nil
	}
	if _, err := serviceSessionChange("xray", EngineStartRequest{}); !errors.Is(err, errServiceUnavailable) {
		t.Fatalf("change error after service replacement = %v", err)
	}
	if calls != 2 {
		t.Fatalf("dial attempts = %d", calls)
	}
	if err := <-written; !errors.Is(err, io.EOF) {
		t.Fatalf("the change was written to an unidentified service: %v", err)
	}
}

func TestActiveEngineReadsASingleServiceSnapshot(t *testing.T) {
	previous, previousIPC := dialServiceCommand, useServiceIPC
	process := serviceProcess.Load()
	useServiceIPC = true
	t.Cleanup(func() {
		dialServiceCommand, useServiceIPC = previous, previousIPC
		serviceProcess.Store(process)
	})
	var queries int
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		client, server := net.Pipe()
		queries++
		go func() {
			defer server.Close()
			var command struct {
				Action  string
				Payload struct{ EngineID string }
			}
			if err := json.NewDecoder(server).Decode(&command); err != nil {
				t.Error(err)
				return
			}
			if command.Action != "engine_status" || command.Payload.EngineID != "" {
				t.Errorf("asked for an engine instead of the service's active engine: %+v", command)
			}
			_, _ = io.WriteString(server, `{"ok":true,"data":{"engineId":"mihomo"}}`)
		}()
		return client, 1, nil
	}
	if got := new(CoreController).activeEngineID(); got != "mihomo" || queries != 1 {
		t.Fatalf("active engine = %q after %d queries", got, queries)
	}
}

func TestSessionChange_ReplacesAnExperimentalDLLPolicy(t *testing.T) {
	if _, linked := engineRegistry["xray"]; !linked {
		t.Skip("requires xray's own-traffic adapter")
	}
	previousIPC, previousDial := useServiceIPC, dialServiceCommand
	enabled, partial := ownTrafficV1Enabled, ownTrafficAllowPartialAdapters
	appTraffic.mu.Lock()
	backend, session := appTraffic.backend, appTraffic.session
	appTraffic.session = nil
	appTraffic.mu.Unlock()
	t.Cleanup(func() {
		useServiceIPC, dialServiceCommand = previousIPC, previousDial
		ownTrafficV1Enabled, ownTrafficAllowPartialAdapters = enabled, partial
		appTraffic.mu.Lock()
		if appTraffic.session != nil {
			appTraffic.session.Close()
		}
		appTraffic.backend, appTraffic.session = backend, session
		appTraffic.mu.Unlock()
	})

	useServiceIPC, ownTrafficV1Enabled, ownTrafficAllowPartialAdapters = true, true, true
	RegisterOwnTrafficBackend(owntraffic.Backend{
		Physical: func(context.Context) (owntraffic.Path, error) { return owntraffic.Path{}, nil },
	})
	if !ownTrafficEnabled() {
		t.Fatal("own traffic is unavailable in the test")
	}
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		t.Error("the DLL contacted the service before choosing replace")
		return nil, 0, io.EOF
	}

	request := EngineStartRequest{Opts: map[string]string{
		sessionSwapOption: "1", sessionSwapIDOption: "policy",
		ownTrafficOption: `{"version":1,"revision":1,"scope":"fixture","kind":"physicalDirect"}`,
	}}
	x := new(CoreController)
	if got := x.engineStart("xray", request); got != glitchCoreResultReplace {
		t.Fatalf("installing a policy returned %d", got)
	}
	appTraffic.mu.Lock()
	appTraffic.session = owntraffic.NewSession()
	appTraffic.mu.Unlock()
	delete(request.Opts, ownTrafficOption)
	if got := x.engineStart("xray", request); got != glitchCoreResultReplace {
		t.Fatalf("switching away from an existing policy returned %d", got)
	}
}

func TestSessionReplay_IndicatesOnlyConfirmedLegacyService(t *testing.T) {
	for _, test := range []struct {
		name, answer          string
		wantLegacy, wantError bool
		retire, reusePID      bool
	}{
		{name: "legacy", answer: `{"ok":true}`, wantLegacy: true},
		{name: "retired legacy", answer: `{"ok":true}`, retire: true},
		{name: "reused legacy PID", answer: `{"ok":true}`, retire: true, reusePID: true},
		{name: "snapshot may still be in flight", answer: `{"ok":true,"data":{"sessionSnapshot":true}}`},
		{name: "malformed acknowledgement", answer: `{"ok":true,"data":{"sessionSnapshot":"true"}}`, wantError: true},
		{name: "unrecognized acknowledgement", answer: `{"ok":true,"data":{}}`, wantError: true},
		{name: "no answer", wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			previous := dialServiceCommand
			process := serviceProcess.Swap(1)
			t.Cleanup(func() {
				dialServiceCommand = previous
				serviceProcess.Store(process)
			})
			events := make(chan string, 1)
			setStatusSink(func(code int32, message string) {
				if code == SessionSnapshotEvent {
					events <- message
				}
			})
			t.Cleanup(func() { setStatusSink(nil) })
			dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					var command struct{ Action string }
					if err := json.NewDecoder(server).Decode(&command); err != nil {
						t.Error(err)
						return
					}
					if command.Action != "replay_session" {
						t.Errorf("asked for %q", command.Action)
					}
					if test.retire {
						reportServiceProcessGone(func() (uint32, error) { return 0, errServiceNotRunning })
						if test.reusePID {
							observeServiceProcess(1, serviceProcessVersion.Load(), false)
						}
					}
					_, _ = io.WriteString(server, test.answer)
				}()
				return client, 1, nil
			}
			if err := serviceReplaySession(); (err != nil) != test.wantError {
				t.Fatalf("replay error = %v, want error: %v", err, test.wantError)
			}
			drained := make(chan struct{})
			deferredStatus.offer(statusEvent{callback: func(int32, string) { close(drained) }}, true)
			select {
			case <-drained:
			case <-time.After(5 * time.Second):
				t.Fatal("the IPC status queue did not drain")
			}
			select {
			case event := <-events:
				if !test.wantLegacy || event != `{"legacy":true}` {
					t.Fatalf("unexpected snapshot event %s", event)
				}
			default:
				if test.wantLegacy {
					t.Fatal("legacy replay had no marker")
				}
			}
		})
	}
}

// A replay asked for before the client's first subscription has no pipe to come
// through, so the first subscription asks for it, and only that one.
func TestFirstSubscription_AsksForTheReplay(t *testing.T) {
	linked := slices.Sorted(maps.Keys(engineRegistry))[0]
	for _, test := range []struct {
		name         string
		registered   bool
		localSession bool
		want         []string
	}{
		{name: "the service's session", registered: true, want: []string{"replay_session"}},
		{name: "a proxy session of the client", registered: true, localSession: true, want: []string{"replay_traffic_block"}},
		{name: "no status port yet"},
	} {
		t.Run(test.name, func(t *testing.T) {
			collectServiceCodes(t)
			attached := recordReplay(t)
			if !test.registered {
				setStatusSink(nil)
			}
			previous, previousIPC := dialServiceCommand, useServiceIPC
			useServiceIPC = true
			t.Cleanup(func() { dialServiceCommand, useServiceIPC = previous, previousIPC })
			if test.localSession {
				x := globalController.Load()
				x.standIn(linked, 0).connectedAtUnixMs.Store(1)
				t.Cleanup(x.closeCurrent)
			}
			asked := make(chan string, 4)
			dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					var command struct{ Action string }
					_ = json.NewDecoder(server).Decode(&command)
					asked <- command.Action
					_, _ = io.WriteString(server, `{"ok":true,"data":{"sessionSnapshot":true}}`)
				}()
				return client, 1, nil
			}

			replayed := make(chan struct{})
			quit := make(chan struct{})
			dials := 0
			runServiceEventLoop(func() (net.Conn, uint32, error) {
				switch dials++; dials {
				case 1:
					return nil, 0, errors.New("the service is not up")
				case 4:
					close(quit)
					return nil, 0, errors.New("end of the test")
				}
				return answeringEventPipe(), 1, nil
			}, func() (uint32, error) { return 1, nil }, time.Millisecond, quit, func() {}, func() {
				defer close(replayed)
				replayMissedSession()
			})
			select {
			case <-replayed:
			case <-time.After(5 * time.Second):
				t.Fatal("the first subscription asked for no replay")
			}
			close(asked)
			var got []string
			for action := range asked {
				got = append(got, action)
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("the service was asked %q, want %q", got, test.want)
			}
			if test.localSession {
				attached.require(t, fmt.Sprintf("501 [%s] Connected (already running)", engineDisplayName(linked)), "511 "+linked)
			} else {
				attached.require(t)
			}
		})
	}
}

// The replay a first subscription asks for reaches the client through that
// subscription.
func TestFirstSubscription_BringsTheReplay(t *testing.T) {
	replaceController(t, &CoreController{})
	forgetServiceProcess(t)
	heard := make(chan int32, 8)
	setStatusSink(func(code int32, _ string) {
		if code == EngineConnected || code == ServerEvent || code == SessionSnapshotEvent {
			heard <- code
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	previousDial, previousIPC := dialServiceCommand, useServiceIPC
	useServiceIPC = true
	t.Cleanup(func() { dialServiceCommand, useServiceIPC = previousDial, previousIPC })

	events, service := net.Pipe()
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_ = json.NewDecoder(server).Decode(new(struct{}))
			_, _ = io.WriteString(server, `{"ok":true,"data":{"sessionSnapshot":true}}`)
			frames := json.NewEncoder(service)
			for _, frame := range []serviceStatusEvent{
				{Type: "status", Code: EngineConnected, Message: "up"},
				{Type: "status", Code: ServerEvent, Message: "{}"},
				{Type: "status", Code: SessionSnapshotEvent, Message: "{}"},
			} {
				_ = frames.Encode(frame)
			}
		}()
		return client, 1, nil
	}
	go func() {
		if _, err := service.Read(make([]byte, 1)); err == nil {
			_, _ = io.WriteString(service, ownTrafficInvalidationLine)
		}
	}()

	quit, ended := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		close(quit)
		service.Close()
		<-ended
	})
	dials := 0
	go func() {
		defer close(ended)
		runServiceEventLoop(func() (net.Conn, uint32, error) {
			if dials++; dials > 1 {
				return nil, 0, errors.New("one subscription is enough")
			}
			return events, 1, nil
		}, func() (uint32, error) { return 1, nil }, time.Millisecond, quit, func() {}, replayMissedSession)
	}()
	for _, want := range []int32{EngineConnected, ServerEvent, SessionSnapshotEvent} {
		select {
		case got := <-heard:
			if got != want {
				t.Fatalf("the client heard %d, want %d", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the client did not hear %d", want)
		}
	}
}

// A change goes to the service only when it knows how: one from before would
// answer the option as a start over a running session and change nothing. The
// result is the service's, and so are the events, so the client adds none.
func TestSessionChange_AsksAServiceThatKnowsIt(t *testing.T) {
	codes := collectServiceCodes(t)
	linked := slices.Sorted(maps.Keys(engineRegistry))[0]
	const mark = "made-up:7"
	var commands []string
	var forwarded EngineStartRequest
	answer := func(t *testing.T, pong, start string) {
		previous, previousIPC := dialServiceCommand, useServiceIPC
		useServiceIPC, commands, forwarded = true, nil, EngineStartRequest{}
		t.Cleanup(func() { dialServiceCommand, useServiceIPC = previous, previousIPC })
		dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
			client, server := net.Pipe()
			var command struct {
				Action  string
				Payload struct{ Request string }
			}
			go func() {
				defer server.Close()
				_ = json.NewDecoder(server).Decode(&command)
				commands = append(commands, command.Action)
				if command.Action == "engine_start" {
					if err := json.Unmarshal([]byte(command.Payload.Request), &forwarded); err != nil {
						t.Error(err)
					}
				}
				_, _ = io.WriteString(server, map[string]string{"ping": pong, "engine_start": start}[command.Action])
			}()
			return client, 1, nil
		}
	}
	change := func(named, bound bool) int32 {
		opts := map[string]string{sessionSwapOption: "1", sessionSwapIDOption: "ask"}
		if named {
			opts[sessionSwapOfOption] = mark
		}
		if bound {
			opts[sessionSwapMayLackOption] = ""
		}
		return globalController.Load().engineStart(linked, EngineStartRequest{Opts: opts})
	}
	const knows = `{"ok":true,"data":{"message":"pong","sessionSwapId":true}}`
	const knowsNames = `{"ok":true,"data":{"message":"pong","sessionSwapId":true,"sessionSwapOf":true}}`
	for _, tc := range []struct {
		name, pong, start string
		want              int32
		asked             []string
		named             bool
	}{
		{"a service from before", `{"ok":true,"data":{"message":"pong"}}`, `{"ok":true}`, glitchCoreResultReplace, []string{"ping"}, false},
		{"a service without request ids", `{"ok":true,"data":{"sessionSwap":true}}`, `{"ok":true}`, glitchCoreResultReplace, []string{"ping"}, false},
		{"taken", knows, `{"ok":true,"data":{"result":0}}`, glitchCoreResultSuccess, []string{"ping", "engine_start"}, false},
		{"refused", knows, `{"ok":true,"data":{"result":1}}`, glitchCoreResultError, []string{"ping", "engine_start"}, false},
		{"another tunnel", knows, `{"ok":true,"data":{"result":3}}`, glitchCoreResultReplace, []string{"ping", "engine_start"}, false},
		{"no answer to the change", knows, "", glitchCoreResultServiceUnavailable, []string{"ping", "engine_start"}, false},
		{"missing result", knows, `{"ok":true,"data":{}}`, glitchCoreResultServiceUnavailable, []string{"ping", "engine_start"}, false},
		{"invalid result", knows, `{"ok":true,"data":{"result":10}}`, glitchCoreResultServiceUnavailable, []string{"ping", "engine_start"}, false},
		{"no answer at all", "", "", glitchCoreResultServiceUnavailable, []string{"ping"}, false},
		{"named to a service that would not see it", knows, `{"ok":true,"data":{"result":0}}`, glitchCoreResultReplace, []string{"ping"}, true},
		{"named and taken", knowsNames, `{"ok":true,"data":{"result":0}}`, glitchCoreResultSuccess, []string{"ping", "engine_start"}, true},
		{"named, another session", knowsNames, `{"ok":true,"data":{"result":3}}`, glitchCoreResultReplace, []string{"ping", "engine_start"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer(t, tc.pong, tc.start)
			if got := change(tc.named, false); got != tc.want || !slices.Equal(commands, tc.asked) {
				t.Errorf("the answer is %d over %v, want %d over %v", got, commands, tc.want, tc.asked)
			}
			of, named := forwarded.Opts[sessionSwapOfOption]
			if sent := slices.Contains(tc.asked, "engine_start"); named != (sent && tc.named) || named && of != mark {
				t.Errorf("the service was given the mark %q (%v)", of, named)
			}
		})
	}
	t.Run("bound to lists", func(t *testing.T) {
		answer(t, knowsNames, `{"ok":true,"data":{"result":0}}`)
		if got := change(true, true); got != glitchCoreResultReplace || !slices.Equal(commands, []string{"ping"}) {
			t.Errorf("a service that would not see it: %d over %v", got, commands)
		}
		answer(t, `{"ok":true,"data":{"message":"pong","sessionSwapId":true,"sessionSwapOf":true,"sessionSwapMayLack":true}}`, `{"ok":true,"data":{"result":0}}`)
		if got := change(true, true); got != glitchCoreResultSuccess {
			t.Errorf("one that knows it: %d over %v", got, commands)
		}
	})
	if got := codes(); len(got) != 0 {
		t.Errorf("the client said %v itself", fmt.Sprint(got))
	}
}
