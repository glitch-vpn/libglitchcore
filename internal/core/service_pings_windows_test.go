//go:build service && windows

package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const askForPings = `{"action":"measure_pings","payload":{"links":["a","b"],"timeoutMs":70000,"concurrency":9000,"ownTraffic":{},"checkCut":true}}`

func (c *commandPipeClient) pingResult(t *testing.T) (result pinger.Result) {
	t.Helper()
	if !c.replies.Scan() {
		t.Fatalf("no result: %v", c.replies.Err())
	}
	if err := json.Unmarshal(c.replies.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestTheServicePingsWithTheSwitchOnAndOff(t *testing.T) {
	for name, on := range map[string]bool{"on": true, "off": false} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			trafficBlock.on = on
			measuredBy(t, func(_ context.Context, req pinger.Request, onResult func(pinger.Result)) {
				if (req.Way != nil) != on || !slices.Equal(req.Links, []string{"a", "b"}) || req.TimeoutMs != 10_000 || req.Concurrency != 0 || req.HasOwnTraffic() || !req.CheckCut {
					t.Errorf("measured %+v", req)
				}
				onResult(pinger.Result{Index: 1, Alive: true, DelayMs: 40})
				onResult(pinger.Result{Index: 0, Error: "malformed HTTP response: a page of the server's"})
				onResult(pinger.Result{Index: 2, Error: notMeasured})
			})
			client := rig.connect(t, pipeCaller{user: rig.user})
			if resp := client.send(t, askForPings); !resp.OK {
				t.Fatalf("refused: %s", resp.Error)
			}
			if first, second, third := client.pingResult(t), client.pingResult(t), client.pingResult(t); first.DelayMs != 40 || first.Index != 1 || second.Error != "unreachable" || third.Error != notMeasured {
				t.Errorf("got %+v, %+v, %+v", first, second, third)
			}
			client.waitClosed(t)
		})
	}
}

func TestTheServiceRefusesPings(t *testing.T) {
	for name, arrange := range map[string]func(*passRig, *pipeCaller){
		"to another user":          func(_ *passRig, caller *pipeCaller) { caller.user = madeUpUserSID(t, "1002") },
		"with the user unreadable": func(rig *passRig, _ *pipeCaller) { rig.service.access.trafficHidden = true },
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			measuredBy(t, func(context.Context, pinger.Request, func(pinger.Result)) { t.Error("measured") })
			caller := pipeCaller{user: rig.user}
			arrange(rig, &caller)
			if resp := rig.connect(t, caller).send(t, askForPings); resp.OK {
				t.Error("admitted")
			}
		})
	}
}

func TestAPingToALongAddressIsRefused(t *testing.T) {
	for length, admitted := range map[int]bool{2048: true, 2049: false} {
		payload := json.RawMessage(fmt.Sprintf(`{"links":["a"],"probeUrl":%q}`, strings.Repeat("a", length)))
		if resp := admitPings(payload); resp.OK != admitted {
			t.Errorf("%d bytes: admitted %v", length, resp.OK)
		}
	}
}

func TestARunThatWaitsEndsWithTheOthers(t *testing.T) {
	rig := newPassRig(t)
	for range cap(servicePingRuns) {
		servicePingRuns <- struct{}{}
	}
	t.Cleanup(func() {
		for range cap(servicePingRuns) {
			<-servicePingRuns
		}
	})
	measuredBy(t, func(context.Context, pinger.Request, func(pinger.Result)) { t.Error("measured") })
	server, client := net.Pipe()
	defer client.Close()
	waiting := admitPings(json.RawMessage(`{"links":["a"]}`)).pings
	rig.service.onActiveUserUnreadable()
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if waiting.serve(ctx, server, func(pipeResponse) bool { t.Error("begun"); return true }); ctx.Err() != nil {
		t.Error("it still waits")
	}
}

func TestWhatEndsTheServicesPings(t *testing.T) {
	for name, end := range map[string]func(*passRig, *commandPipeClient){
		"the client leaves": func(_ *passRig, client *commandPipeClient) { client.conn.Close() },
		"the client writes": func(_ *passRig, client *commandPipeClient) { _, _ = client.conn.Write([]byte("\n")) },
		"a session starts":  func(*passRig, *commandPipeClient) { endPings() },
		"the traffic block is set": func(*passRig, *commandPipeClient) {
			dispatchCommand(pipeCommand{Action: "set_traffic_block", Payload: json.RawMessage(`{"request":"{\"on\":true,\"keep\":true,\"trial\":1}"}`)})
		},
		"the user cannot be read": func(rig *passRig, _ *commandPipeClient) { rig.service.onActiveUserUnreadable() },
		"another user is served": func(rig *passRig, _ *commandPipeClient) {
			rig.service.access.changeServedUser(madeUpUserSID(t, "1002"), rig.service.onServedUserChange)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			started, ended := make(chan struct{}), make(chan struct{})
			measuredBy(t, func(ctx context.Context, _ pinger.Request, _ func(pinger.Result)) {
				close(started)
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
			<-client.done
			if len(servicePingRuns) != 0 {
				t.Error("the run is still counted")
			}
		})
	}
}

// The client greets its server once the pipe closes.
func TestThePipeClosesAfterThePingsTunnels(t *testing.T) {
	for name, end := range map[string]func(*commandPipeClient){
		"the client writes": func(client *commandPipeClient) { _, _ = client.conn.Write([]byte("\n")) },
		"a start here":      func(*commandPipeClient) { endPings() },
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			started, open := make(chan struct{}), atomic.Bool{}
			measuredBy(t, func(ctx context.Context, _ pinger.Request, _ func(pinger.Result)) {
				open.Store(true)
				close(started)
				<-ctx.Done()
				time.Sleep(100 * time.Millisecond)
				open.Store(false)
			})
			client := rig.connect(t, pipeCaller{user: rig.user})
			if resp := client.send(t, askForPings); !resp.OK {
				t.Fatalf("refused: %s", resp.Error)
			}
			<-started
			end(client)
			if client.replies.Scan() {
				t.Errorf("wrote %s", client.replies.Text())
			}
			if open.Load() {
				t.Error("the pipe closed before the tunnels")
			}
			client.waitClosed(t)
		})
	}
}

// A client that reads nothing would hold a run for good.
func TestAStartEndsARunWhoseClientDoesNotRead(t *testing.T) {
	rig := newPassRig(t)
	writing := make(chan struct{})
	measuredBy(t, func(_ context.Context, _ pinger.Request, onResult func(pinger.Result)) {
		close(writing)
		onResult(pinger.Result{Alive: true})
	})
	client := rig.connect(t, pipeCaller{user: rig.user})
	if resp := client.send(t, askForPings); !resp.OK {
		t.Fatalf("refused: %s", resp.Error)
	}
	<-writing
	time.Sleep(50 * time.Millisecond)
	endPings()
	client.waitClosed(t)
}

func TestARunEndedWithItsCommandIsNotBegun(t *testing.T) {
	rig := newPassRig(t)
	measuredBy(t, func(context.Context, pinger.Request, func(pinger.Result)) { t.Error("measured") })
	client := rig.connect(t, pipeCaller{user: rig.user})
	go func() { _, _ = io.WriteString(client.conn, askForPings+"\n\n") }()
	client.waitClosed(t)
}

func TestAThirdRunOfPingsWaits(t *testing.T) {
	rig := newPassRig(t)
	finish := make(chan struct{})
	measuredBy(t, func(context.Context, pinger.Request, func(pinger.Result)) { <-finish })
	admitted := make(chan bool, 3)
	for range 3 {
		client := rig.connect(t, pipeCaller{user: rig.user})
		go fmt.Fprintln(client.conn, askForPings)
		go func() { admitted <- client.replies.Scan() && client.replies.Text() == `{"ok":true}` }()
	}
	for i := range 3 {
		if i == 2 {
			select {
			case <-admitted:
				t.Error("three at a time")
			case <-time.After(100 * time.Millisecond):
			}
			close(finish)
		}
		select {
		case ok := <-admitted:
			if !ok {
				t.Error("a run was refused")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a run was not begun")
		}
	}
}

func TestAStopOfTheServiceCallsNoServerDead(t *testing.T) {
	service, stop := context.WithCancel(context.Background())
	measuredBy(t, func(ctx context.Context, _ pinger.Request, onResult func(pinger.Result)) {
		stop()
		<-ctx.Done()
		onResult(pinger.Result{Error: "context canceled"})
	})
	server, client := net.Pipe()
	written := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(client)
		written <- b
	}()
	admitPings(json.RawMessage(`{"links":["a"]}`)).pings.serve(service, server, func(pipeResponse) bool { return true })
	_ = server.Close()
	if b := <-written; len(b) != 0 {
		t.Errorf("wrote %s", b)
	}
}
