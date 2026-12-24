//go:build service && windows

package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/conninspect"
	"golang.org/x/sys/windows"
)

// fakeIdentities stands in for the token read: each server end of an
// in-memory pipe is registered with the caller it plays.
type fakeIdentities struct {
	callers sync.Map
}

func injectIdentities(t *testing.T) *fakeIdentities {
	t.Helper()
	identities := &fakeIdentities{}
	previousIdentify := identifyPipeClient
	identifyPipeClient = func(conn net.Conn) (pipeCaller, error) {
		caller, ok := identities.callers.Load(conn)
		if !ok {
			return pipeCaller{}, errors.New("unknown connection")
		}
		return caller.(pipeCaller), nil
	}
	t.Cleanup(func() { identifyPipeClient = previousIdentify })
	return identities
}

type commandPipeClient struct {
	conn    net.Conn
	replies *bufio.Scanner
	done    chan struct{}
}

func startCommandPipe(t *testing.T, access *pipeAccess, connections *pipeConnections, identities *fakeIdentities, caller pipeCaller) *commandPipeClient {
	t.Helper()
	Initialize()
	server, client := net.Pipe()
	identities.callers.Store(server, caller)
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer close(done)
		handleCommandConnection(ctx, server, access, connections)
	}()
	t.Cleanup(func() {
		cancel()
		client.Close()
		<-done
	})
	return &commandPipeClient{conn: client, replies: bufio.NewScanner(client), done: done}
}

func (c *commandPipeClient) ping(t *testing.T) pipeResponse {
	t.Helper()
	return c.send(t, `{"action":"ping"}`)
}

func (c *commandPipeClient) send(t *testing.T, command string) pipeResponse {
	t.Helper()
	c.conn.SetDeadline(time.Now().Add(5 * time.Second))
	// The service may refuse before it reads, and an in-memory pipe has no
	// buffer to hold the command meanwhile.
	go fmt.Fprintln(c.conn, command)
	return c.reply(t)
}

func (c *commandPipeClient) reply(t *testing.T) pipeResponse {
	t.Helper()
	if !c.replies.Scan() {
		t.Fatalf("no reply: %v", c.replies.Err())
	}
	var resp pipeResponse
	if err := json.Unmarshal(c.replies.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func (c *commandPipeClient) waitClosed(t *testing.T) {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stayed open")
	}
}

func newCommandPipeConnections() *pipeConnections {
	return newPipeConnections(maxCommandConnections, maxCommandConnectionsPerCaller)
}

func newEventPipeConnections() *pipeConnections {
	return newPipeConnections(maxEventConnections, maxEventConnectionsPerCaller)
}

func TestCommandPipeAnswersTheServedUser(t *testing.T) {
	servedUser := madeUpUserSID(t, "1001")
	client := startCommandPipe(t, servedAccess(t, servedUser), newCommandPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	if resp := client.ping(t); !resp.OK {
		t.Fatalf("ping refused: %s", resp.Error)
	}
}

func TestCommandPipeRefusesAnotherUser(t *testing.T) {
	access := servedAccess(t, madeUpUserSID(t, "1001"))
	client := startCommandPipe(t, access, newCommandPipeConnections(), injectIdentities(t), pipeCaller{user: madeUpUserSID(t, "1002")})
	if resp := client.ping(t); resp.OK || resp.Error != accessDeniedReply {
		t.Fatalf("got %+v, want access denied", resp)
	}
	client.waitClosed(t)
}

func TestCommandPipeRefusesEveryUserWhenNobodyIsServed(t *testing.T) {
	client := startCommandPipe(t, newPipeAccess(), newCommandPipeConnections(), injectIdentities(t), pipeCaller{user: madeUpUserSID(t, "1001")})
	if resp := client.ping(t); resp.OK {
		t.Fatal("a command passed with nobody served")
	}
}

func TestCommandPipeAnswersSystemAndAdministrators(t *testing.T) {
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	for name, caller := range map[string]pipeCaller{
		"system":        {user: system},
		"administrator": {user: madeUpUserSID(t, "500"), administrator: true},
	} {
		t.Run(name, func(t *testing.T) {
			access := servedAccess(t, madeUpUserSID(t, "1001"))
			client := startCommandPipe(t, access, newCommandPipeConnections(), injectIdentities(t), caller)
			if resp := client.ping(t); !resp.OK {
				t.Fatalf("ping refused: %s", resp.Error)
			}
		})
	}
}

func TestCommandPipeChecksEveryCommandAgainstTheUserServedNow(t *testing.T) {
	first := madeUpUserSID(t, "1001")
	access := servedAccess(t, first)
	client := startCommandPipe(t, access, newCommandPipeConnections(), injectIdentities(t), pipeCaller{user: first})
	if resp := client.ping(t); !resp.OK {
		t.Fatalf("ping refused: %s", resp.Error)
	}
	setServedUser(access, madeUpUserSID(t, "1002"))
	if resp := client.ping(t); resp.OK {
		t.Fatal("a command passed after the served user changed")
	}
}

// showTraffic turns on what a change of served user turns off.
func showTraffic(t *testing.T) {
	t.Helper()
	previousInspector := connInspectEnabled.Load()
	previousVerbosity := atomic.LoadInt32(&statusVerbosity)
	applyConnInspector(true)
	applyStatusVerbosity(2)
	t.Cleanup(func() {
		connInspectEnabled.Store(previousInspector)
		atomic.StoreInt32(&statusVerbosity, previousVerbosity)
	})
}

func servedService(t *testing.T, user *windows.SID) *glitchService {
	t.Helper()
	service := newGlitchService()
	setServedUser(service.access, user)
	return service
}

func TestServedUserChangeHidesTheTrafficAndClosesWhatIsNoLongerAdmitted(t *testing.T) {
	first := madeUpUserSID(t, "1001")
	administratorCaller := pipeCaller{user: madeUpUserSID(t, "500"), administrator: true}
	service := servedService(t, first)
	identities := injectIdentities(t)
	showTraffic(t)

	switchedAwayCommands := startCommandPipe(t, service.access, service.commandConnections, identities, pipeCaller{user: first})
	if resp := switchedAwayCommands.ping(t); !resp.OK {
		t.Fatalf("ping refused: %s", resp.Error)
	}
	administratorCommands := startCommandPipe(t, service.access, service.commandConnections, identities, administratorCaller)
	if resp := administratorCommands.ping(t); !resp.OK {
		t.Fatalf("ping refused: %s", resp.Error)
	}
	unidentifiedCommands := startCommandPipe(t, service.access, service.commandConnections, identities, pipeCaller{user: madeUpUserSID(t, "1002")})
	waitForOpenConnections(t, service.commandConnections, 3)

	switchedAwayEvents := startEventPipe(t, service.hub, service.access, service.eventConnections, identities, pipeCaller{user: first})
	switchedAwayEvents.subscribe(t)
	if !switchedAwayEvents.receives(t, service.hub) {
		t.Fatal("the served user received no event")
	}
	administratorEvents := startEventPipe(t, service.hub, service.access, service.eventConnections, identities, administratorCaller)
	administratorEvents.subscribe(t)
	if !administratorEvents.receives(t, service.hub) {
		t.Fatal("an administrator received no event")
	}

	service.access.changeServedUser(madeUpUserSID(t, "1002"), service.onServedUserChange)

	if connInspectEnabled.Load() {
		t.Error("the connection inspector stayed on")
	}
	if verbosity := atomic.LoadInt32(&statusVerbosity); verbosity != -1 {
		t.Errorf("logging stayed at level %d", verbosity)
	}
	switchedAwayCommands.waitClosed(t)
	unidentifiedCommands.waitClosed(t)
	switchedAwayEvents.waitClosed(t)
	if resp := administratorCommands.ping(t); !resp.OK {
		t.Fatalf("an administrator lost the command pipe: %s", resp.Error)
	}
	if !administratorEvents.receives(t, service.hub) {
		t.Fatal("an administrator lost the event pipe")
	}
}

func TestFullEventQueueReplacesTheTrafficBlock(t *testing.T) {
	hub := newServiceEventHub()
	client, server := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	release := make(chan struct{})
	started := make(chan struct{})
	hub.Subscribe(context.Background(), &blockFirstWrite{Conn: server, started: started, release: release}, false)

	const blocker = `{"type":"status","code":300,"message":"blocker"}`
	const older = `{"type":"status","code":601,"message":"{\"on\":false,\"trial\":1}"}`
	const newer = `{"type":"status","code":601,"message":"{\"on\":true,\"trial\":2}"}`
	if hub.Publish(blocker) != 1 {
		t.Fatal("the blocker was not queued")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("the writer did not block on the first frame")
	}
	if hub.Publish(older) != 1 {
		t.Fatal("the older traffic block was not queued")
	}
	for range 80 {
		hub.Publish(`{"type":"status","code":300}`)
	}
	if hub.Publish(newer) != 1 {
		t.Fatal("the newer traffic block was not queued")
	}
	close(release)

	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewReader(client)
	var got []string
	for {
		line, err := lines.ReadString('\n')
		if err != nil {
			break
		}
		got = append(got, strings.TrimRight(line, "\n"))
	}
	if len(got) == 0 || got[0] != blocker {
		t.Fatalf("first frame = %q", got)
	}
	if len(got) < 2 || got[1] != newer {
		t.Fatalf("the queued traffic block = %q", got)
	}
	for _, line := range got {
		if line == older {
			t.Fatal("the older traffic block was still queued")
		}
	}
}

type blockFirstWrite struct {
	net.Conn
	once    sync.Once
	started chan struct{}
	release <-chan struct{}
}

func (c *blockFirstWrite) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	select {
	case <-c.release:
	case <-time.After(5 * time.Second):
		return 0, errors.New("the first write was not released")
	}
	return c.Conn.Write(p)
}

func TestReplacingATrafficBlockKeepsNotKept(t *testing.T) {
	sub := &serviceEventSubscriber{wake: make(chan struct{}, 1)}
	const older = `{"type":"status","code":601,"message":"{\"on\":false,\"localNetworks\":false,\"notKept\":true}","ts":"t1"}`
	const newer = `{"type":"status","code":601,"message":"{\"on\":true,\"localNetworks\":true}","ts":"t2"}`
	if !sub.push(older) || !sub.push(newer) {
		t.Fatal("the traffic block was not queued")
	}
	if len(sub.queue) != 1 {
		t.Fatalf("queue = %q", sub.queue)
	}
	var evt serviceStatusEvent
	if err := json.Unmarshal([]byte(sub.queue[0]), &evt); err != nil {
		t.Fatal(err)
	}
	var inner trafficBlockEvent
	if err := json.Unmarshal([]byte(evt.Message), &inner); err != nil {
		t.Fatal(err)
	}
	if !inner.On || !inner.LocalNetworks || !inner.NotKept {
		t.Fatalf("replaced = %+v", inner)
	}
}

func TestFullQueueDoesNotDropTheOwnTrafficInvalidation(t *testing.T) {
	cancelled := false
	sub := &serviceEventSubscriber{
		wake:   make(chan struct{}, 1),
		queue:  []string{ownTrafficInvalidationFrame},
		cancel: func() { cancelled = true },
	}
	for range serviceEventQueueCap - 1 {
		if !sub.push(`{"type":"status","code":300}`) {
			t.Fatal("the queue did not fill")
		}
	}
	const block = `{"type":"status","code":601,"message":"{\"on\":true}"}`
	if !sub.push(block) {
		t.Fatal("the traffic block was not queued")
	}
	if cancelled || len(sub.queue) != serviceEventQueueCap || sub.queue[0] != ownTrafficInvalidationFrame || !slices.Contains(sub.queue, block) {
		t.Fatalf("cancelled=%t queue=%q", cancelled, sub.queue[:2])
	}
}

// A slow client can miss connections, statistics and logs, the oldest first,
// and nothing of what the session did.
func TestFullQueueShedsNoLifecycleEvent(t *testing.T) {
	const connection = `{"type":"status","code":402,"message":"{}"}`
	const statistics = `{"type":"status","code":300,"message":"{}"}`
	const disconnected = `{"type":"status","code":504,"message":""}`
	const block = `{"type":"status","code":601,"message":"{\"on\":true}"}`
	for name, c := range map[string]struct{ queued, came []string }{
		"a traffic block after a stop and connections": {append([]string{disconnected}, slices.Repeat([]string{connection}, serviceEventQueueCap-1)...), []string{block}},
		"a stop after statistics":                      {slices.Repeat([]string{statistics}, serviceEventQueueCap), []string{disconnected}},
		"a stop and a block after connections":         {slices.Repeat([]string{connection}, serviceEventQueueCap), []string{disconnected, block}},
	} {
		t.Run(name, func(t *testing.T) {
			hub := newServiceEventHub()
			_, sub := hub.addSubscriber(func() { t.Error("the subscriber was let go") }, false)
			var want []string
			for _, msg := range append(c.queued, c.came...) {
				if hub.Publish(msg) != 1 {
					t.Fatalf("refused %s", msg)
				}
				if msg == disconnected || msg == block {
					want = append(want, msg)
				}
			}
			kept := slices.DeleteFunc(slices.Clone(sub.queue), func(msg string) bool { return msg == connection || msg == statistics })
			if len(sub.queue) != serviceEventQueueCap || !slices.Equal(kept, want) {
				t.Errorf("%d queued with %q, want %d with %q", len(sub.queue), kept, serviceEventQueueCap, want)
			}
		})
	}
}

func TestFullQueueOfLifecycleEventsLetsTheSubscriberGo(t *testing.T) {
	const connected = `{"type":"status","code":501,"message":""}`
	hub := newServiceEventHub()
	letGo := false
	_, sub := hub.addSubscriber(func() { letGo = true }, false)
	for range serviceEventQueueCap {
		hub.Publish(connected)
	}
	hub.Publish(`{"type":"status","code":402,"message":"{}"}`)
	if letGo || len(sub.queue) != serviceEventQueueCap {
		t.Fatal("a connection cost the subscriber its stream or a lifecycle event")
	}
	hub.Publish(`{"type":"status","code":504,"message":""}`)
	if !letGo {
		t.Error("the subscriber goes on without an event it was not told of")
	}
}

// What is still queued for a client when its recording ends is not sent to it.
func TestQueuedConnectionsOfAPastRecordingAreNotSent(t *testing.T) {
	replaceController(t, &CoreController{})
	hub := newServiceEventHub()
	_, sub := hub.addSubscriber(func() {}, false)
	setStatusSink(func(code int32, message string) {
		frame, _ := json.Marshal(serviceStatusEvent{Type: "status", Code: code, Message: message})
		hub.Publish(string(frame))
	})
	t.Cleanup(func() { setStatusSink(nil) })
	applyConnInspector(true)
	t.Cleanup(func() { applyConnInspector(false) })
	record := func(host string) { globalController.Load().emitConn(conninspect.Record{Host: host}) }
	record("past.test")
	applyConnInspector(false)
	applyConnInspector(true)
	record("present.test")
	if msg, ok := sub.next(t.Context()); !ok || !strings.Contains(msg, "present.test") {
		t.Errorf("sent %s, want the present recording's connection", msg)
	}
}

func TestFullQueueOfProtectedFramesCancelsTheSubscriber(t *testing.T) {
	cancelled := false
	sub := &serviceEventSubscriber{
		wake:   make(chan struct{}, 1),
		cancel: func() { cancelled = true },
	}
	for range serviceEventQueueCap {
		sub.queue = append(sub.queue, ownTrafficInvalidationFrame)
	}
	const block = `{"type":"status","code":601,"message":"{\"on\":true}"}`
	if sub.push(block) || !cancelled || len(sub.queue) != serviceEventQueueCap || sub.queue[0] != ownTrafficInvalidationFrame {
		t.Fatalf("cancelled=%t accepted a 601 by dropping a protected frame, queue=%d", cancelled, len(sub.queue))
	}
}

// A window that has just opened can ask for the replay twice, and each one goes
// to every window. A window that was there hears again what it already knew: no
// new revision, no other server, and one end for a start or a stop.
func TestReplay_AskedForTwiceReachesEverySubscriber(t *testing.T) {
	x := new(CoreController)
	t.Cleanup(x.closeCurrent)
	hub := newServiceEventHub()
	_, opened := hub.addSubscriber(func() {}, false)
	_, there := hub.addSubscriber(func() {}, false)
	publishStatus(t, hub)
	heard := func(want ...int32) []string {
		t.Helper()
		var frames [2][]string
		for i, sub := range []*serviceEventSubscriber{opened, there} {
			sub.mu.Lock()
			frames[i], sub.queue = sub.queue, nil
			sub.mu.Unlock()
		}
		var got []int32
		for _, frame := range frames[0] {
			code, _, _ := serviceEventParts(frame)
			got = append(got, code)
		}
		if !slices.Equal(frames[0], frames[1]) || !slices.Equal(got, want) {
			t.Fatalf("the window that opened heard %q, the other %q, want the codes %v", frames[0], frames[1], want)
		}
		return frames[0]
	}

	_, _, done, err := x.beginStart(engineStart{engine: "xray"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	x.replaySession()
	x.replaySession()
	heard(EngineConnecting, EngineConnecting, EngineConnecting)
	s := x.standIn("xray", 0)
	s.serverSelJSON.Store(`{"name":"made up"}`)
	s.ipStateJSON.Store(`{"ipv4":"192.0.2.1"}`)
	x.finishStart(s, nil)
	done()
	heard(EngineConnected, ServerEvent, IPEvent, SessionSnapshotEvent)

	x.replaySession()
	first := heard(EngineConnected, ServerEvent, IPEvent, SessionSnapshotEvent)
	x.replaySession()
	if second := heard(EngineConnected, ServerEvent, IPEvent, SessionSnapshotEvent); !slices.Equal(first, second) {
		t.Fatalf("the second replay said %q after %q", second, first)
	}

	x.coreMutex.Lock()
	x.stopSession("xray")
	x.replaySession()
	x.replaySession()
	heard(EngineDisconnecting, EngineDisconnecting, EngineDisconnecting)
	x.coreMutex.Unlock()
	waitFor(t, "the stop to end", func() bool {
		x.turn.Lock()
		defer x.turn.Unlock()
		return x.stopping == 0
	})
	heard(EngineDisconnected, SessionSnapshotEvent)
}

// publishStatus hands the hub every status event but the stats.
func publishStatus(t *testing.T, hub *serviceEventHub) {
	t.Helper()
	setStatusSink(func(code int32, message string) {
		if code == StatsEvent {
			return
		}
		frame, err := json.Marshal(serviceStatusEvent{Type: "status", Code: code, Message: message})
		if err != nil {
			t.Error(err)
		}
		hub.Publish(string(frame))
	})
	t.Cleanup(func() { setStatusSink(nil) })
}

// A client that asked for no replay hears of the session it started, by its
// instance and revision, over the event pipe.
func TestEventPipe_BringsTheSnapshotOfAStart(t *testing.T) {
	x := new(CoreController)
	t.Cleanup(x.closeCurrent)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	hub := newServiceEventHub()
	client := startEventPipe(t, hub, access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, access, 1)
	publishStatus(t, hub)

	links := func(string) ([]string, error) { return nil, nil }
	launch := func(s *engineSession, _ *tunCopy) error {
		s.run = idleRun{}
		x.current.Store(s)
		return nil
	}
	if got := x.startSession("xray", EngineStartRequest{}, links, launch); got != glitchCoreResultSuccess {
		t.Fatalf("start = %d", got)
	}
	var snapshot sessionSnapshot
	for _, want := range []int32{EngineConnecting, EngineConnected, SessionSnapshotEvent} {
		var frame serviceStatusEvent
		for frame.Type != "status" {
			if !client.lines.Scan() {
				t.Fatalf("no event %d: %v", want, client.lines.Err())
			}
			if err := json.Unmarshal(client.lines.Bytes(), &frame); err != nil {
				t.Fatal(err)
			}
		}
		if frame.Code != want {
			t.Fatalf("the client heard %d, want %d", frame.Code, want)
		}
		if want == SessionSnapshotEvent {
			if err := json.Unmarshal([]byte(frame.Message), &snapshot); err != nil {
				t.Fatal(err)
			}
		}
	}
	if snapshot.Engine != "xray" || snapshot.Instance == "" || snapshot.Revision == 0 {
		t.Fatalf("snapshot %+v", snapshot)
	}
}

func TestNotKeptIsAckedAfterTheWrite(t *testing.T) {
	acked := make(chan struct{}, 1)
	previous := ackStoredTrafficBlockNotKept
	ackStoredTrafficBlockNotKept = func() {
		select {
		case acked <- struct{}{}:
		default:
		}
	}
	t.Cleanup(func() { ackStoredTrafficBlockNotKept = previous })

	hub := newServiceEventHub()
	client, server := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	release := make(chan struct{})
	started := make(chan struct{})
	hub.Subscribe(context.Background(), &blockFirstWrite{Conn: server, started: started, release: release}, false)

	const hold = `{"type":"status","code":300,"message":"hold"}`
	const notice = `{"type":"status","code":601,"message":"{\"on\":false,\"localNetworks\":false,\"notKept\":true}"}`
	if hub.Publish(hold) != 1 {
		t.Fatal("the hold was not queued")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("the writer did not block on the first frame")
	}
	if hub.Publish(notice) != 1 {
		t.Fatal("notKept was not queued")
	}
	select {
	case <-acked:
		t.Fatal("notKept was cleared before the client was written")
	case <-time.After(50 * time.Millisecond):
	}
	go func() {
		reader := bufio.NewReader(client)
		for range 2 {
			if _, err := reader.ReadString('\n'); err != nil {
				return
			}
		}
	}()
	close(release)
	select {
	case <-acked:
	case <-time.After(2 * time.Second):
		t.Fatal("notKept was not cleared after the write")
	}
}

func TestDroppedEventSubscriberThatNeverReadsLosesItsConnection(t *testing.T) {
	first := madeUpUserSID(t, "1001")
	service := servedService(t, first)
	client := startEventPipe(t, service.hub, service.access, service.eventConnections, injectIdentities(t), pipeCaller{user: first})
	client.subscribe(t)
	waitForSubscribers(t, service.hub, 1)
	for range 100 {
		service.hub.Publish("event")
	}

	service.access.changeServedUser(madeUpUserSID(t, "1002"), service.onServedUserChange)

	client.waitClosed(t)
	waitForSubscribers(t, service.hub, 0)
}

func TestLegacyEventSubscriberDoesNotReceiveOwnTrafficFrames(t *testing.T) {
	user := madeUpUserSID(t, "1001")
	service := servedService(t, user)
	client := startEventPipe(t, service.hub, service.access, service.eventConnections, injectIdentities(t), pipeCaller{user: user})
	client.subscribe(t)
	waitForSubscribers(t, service.hub, 1)
	service.hub.publish(ownTrafficInvalidationFrame, true)
	const status = `{"type":"status","code":501,"message":"connected"}`
	service.hub.Publish(status)
	if !client.lines.Scan() || client.lines.Text() != status {
		t.Fatalf("legacy subscriber's first frame = %q, %v", client.lines.Text(), client.lines.Err())
	}
}

func TestServiceOwnTrafficInvalidationsReachAnIdleSubscriber(t *testing.T) {
	user := madeUpUserSID(t, "1001")
	service := servedService(t, user)
	prior := serviceOwnTrafficHub.Swap(service.hub)
	defer serviceOwnTrafficHub.Store(prior)
	client := startEventPipe(t, service.hub, service.access, service.eventConnections, injectIdentities(t), pipeCaller{user: user})
	_ = client.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.conn.Write([]byte{ownTrafficEventSubscription}); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if i != 0 {
			// A tunnel transition must notify the client even without a service-side policy.
			InvalidateOwnTraffic()
		}
		if !client.lines.Scan() || client.lines.Text() != ownTrafficInvalidationFrame {
			t.Fatalf("invalidation %d = %q, %v", i, client.lines.Text(), client.lines.Err())
		}
	}
}

func TestServiceOwnTrafficInvalidationDisconnectsABackloggedSubscriber(t *testing.T) {
	hub := newServiceEventHub()
	server, client := net.Pipe()
	defer client.Close()
	hub.Subscribe(t.Context(), server, true)
	for range 128 {
		hub.Publish("event")
	}
	hub.publish(ownTrafficInvalidationFrame, true)
	waitForSubscribers(t, hub, 0)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := client.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("backlogged connection survived the invalidation: %d bytes, %v", n, err)
	}
}

func waitForSubscribers(t *testing.T, hub *serviceEventHub, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		hub.mu.RLock()
		subscribed := len(hub.subscribers)
		hub.mu.RUnlock()
		if subscribed == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d subscribers, want %d", subscribed, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCommandPipeRefusesConnectionsPastTheTotal(t *testing.T) {
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	connections := newPipeConnections(2, maxCommandConnectionsPerCaller)
	identities := injectIdentities(t)
	for range 2 {
		client := startCommandPipe(t, access, connections, identities, pipeCaller{user: servedUser})
		if resp := client.ping(t); !resp.OK {
			t.Fatalf("ping refused: %s", resp.Error)
		}
	}
	startCommandPipe(t, access, connections, identities, pipeCaller{user: servedUser}).waitClosed(t)
}

func TestCommandPipeRefusesACallerPastItsShare(t *testing.T) {
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	connections := newPipeConnections(maxCommandConnections, 1)
	identities := injectIdentities(t)
	if resp := startCommandPipe(t, access, connections, identities, pipeCaller{user: servedUser}).ping(t); !resp.OK {
		t.Fatalf("ping refused: %s", resp.Error)
	}
	second := startCommandPipe(t, access, connections, identities, pipeCaller{user: servedUser})
	if resp := second.ping(t); resp.Error != tooManyConnectionsReply {
		t.Fatalf("got %+v, want the refusal for too many connections", resp)
	}
	second.waitClosed(t)
	administrator := pipeCaller{user: madeUpUserSID(t, "500"), administrator: true}
	if resp := startCommandPipe(t, access, connections, identities, administrator).ping(t); !resp.OK {
		t.Fatalf("another caller was refused with the first one's share: %s", resp.Error)
	}
}

func TestEventPipeRefusesACallerPastItsShare(t *testing.T) {
	servedUser := madeUpUserSID(t, "1001")
	hub := newServiceEventHub()
	access := servedAccess(t, servedUser)
	connections := newPipeConnections(maxEventConnections, 1)
	identities := injectIdentities(t)
	first := startEventPipe(t, hub, access, connections, identities, pipeCaller{user: servedUser})
	first.subscribe(t)
	if !first.receives(t, hub) {
		t.Fatal("the served user received no event")
	}
	second := startEventPipe(t, hub, access, connections, identities, pipeCaller{user: servedUser})
	second.subscribe(t)
	second.waitClosed(t)
}

func shortenFirstMessageTimeout(t *testing.T) {
	previousTimeout := firstMessageTimeout
	firstMessageTimeout = 50 * time.Millisecond
	t.Cleanup(func() { firstMessageTimeout = previousTimeout })
}

func limitCommandsTo64Bytes(t *testing.T) {
	previousLimit := maxCommandBytes
	maxCommandBytes = 64
	t.Cleanup(func() { maxCommandBytes = previousLimit })
}

func waitForOpenConnections(t *testing.T, connections *pipeConnections, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		connections.mu.Lock()
		open := len(connections.open)
		connections.mu.Unlock()
		if open == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections open, want %d", open, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCommandPipeClosesAConnectionSilentPastTheFirstMessageTimeout(t *testing.T) {
	shortenFirstMessageTimeout(t)

	client := startCommandPipe(t, newPipeAccess(), newCommandPipeConnections(), injectIdentities(t), pipeCaller{})
	client.waitClosed(t)
}

func TestCommandPipeRefusesACommandOverTheLimit(t *testing.T) {
	limitCommandsTo64Bytes(t)

	servedUser := madeUpUserSID(t, "1001")
	client := startCommandPipe(t, servedAccess(t, servedUser), newCommandPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	client.conn.SetDeadline(time.Now().Add(5 * time.Second))
	go fmt.Fprintf(client.conn, `{"action":"ping","payload":"%s"}`+"\n", strings.Repeat("x", 200))

	resp := client.reply(t)
	if resp.OK || !strings.Contains(resp.Error, "limited to 64 bytes") {
		t.Fatalf("got %+v, want the size refusal", resp)
	}
	client.waitClosed(t)
}

func TestCommandPipeRefusesAnotherUserBeforeReadingTheCommand(t *testing.T) {
	limitCommandsTo64Bytes(t)

	access := servedAccess(t, madeUpUserSID(t, "1001"))
	client := startCommandPipe(t, access, newCommandPipeConnections(), injectIdentities(t), pipeCaller{user: madeUpUserSID(t, "1002")})
	client.conn.SetDeadline(time.Now().Add(5 * time.Second))
	go fmt.Fprintf(client.conn, `{"action":"ping","payload":"%s"}`+"\n", strings.Repeat("x", 200))

	resp := client.reply(t)
	if resp.Error != accessDeniedReply {
		t.Fatalf("got %+v, want access denied before the size refusal", resp)
	}
	client.waitClosed(t)
}

type eventPipeClient struct {
	conn  net.Conn
	lines *bufio.Scanner
	done  chan struct{}
}

func startEventPipe(t *testing.T, hub *serviceEventHub, access *pipeAccess, connections *pipeConnections, identities *fakeIdentities, caller pipeCaller) *eventPipeClient {
	t.Helper()
	server, client := net.Pipe()
	identities.callers.Store(server, caller)
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer close(done)
		handleEventConnection(ctx, server, hub, access, connections)
	}()
	t.Cleanup(func() {
		cancel()
		client.Close()
		<-done
	})
	return &eventPipeClient{conn: client, lines: bufio.NewScanner(client), done: done}
}

func (c *eventPipeClient) waitClosed(t *testing.T) {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stayed open")
	}
}

func (c *eventPipeClient) subscribe(t *testing.T) {
	t.Helper()
	c.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.conn.Write([]byte{'\n'}); err != nil {
		t.Fatalf("send the first byte: %v", err)
	}
}

// receives publishes until the subscriber reads a line or loses the pipe.
func (c *eventPipeClient) receives(t *testing.T, hub *serviceEventHub) bool {
	t.Helper()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
				hub.Publish("event")
			}
		}
	}()
	return c.lines.Scan()
}

func TestEventPipeSubscribesTheServedUserAfterItsFirstByte(t *testing.T) {
	servedUser := madeUpUserSID(t, "1001")
	hub := newServiceEventHub()
	client := startEventPipe(t, hub, servedAccess(t, servedUser), newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	client.subscribe(t)
	if !client.receives(t, hub) {
		t.Fatalf("the served user received no event: %v", client.lines.Err())
	}
}

func TestEventPipeRefusesAnotherUser(t *testing.T) {
	hub := newServiceEventHub()
	access := servedAccess(t, madeUpUserSID(t, "1001"))
	client := startEventPipe(t, hub, access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: madeUpUserSID(t, "1002")})
	client.subscribe(t)
	if client.receives(t, hub) {
		t.Fatal("another user received an event")
	}
}

func TestEventPipeClosesAConnectionSilentPastTheFirstMessageTimeout(t *testing.T) {
	shortenFirstMessageTimeout(t)

	client := startEventPipe(t, newServiceEventHub(), newPipeAccess(), newEventPipeConnections(), injectIdentities(t), pipeCaller{})
	client.waitClosed(t)
}

func TestEventPipeRefusesConnectionsPastTheTotal(t *testing.T) {
	servedUser := madeUpUserSID(t, "1001")
	hub := newServiceEventHub()
	access := servedAccess(t, servedUser)
	connections := newPipeConnections(1, maxEventConnectionsPerCaller)
	identities := injectIdentities(t)
	first := startEventPipe(t, hub, access, connections, identities, pipeCaller{user: servedUser})
	first.subscribe(t)
	if !first.receives(t, hub) {
		t.Fatal("the served user received no event")
	}
	startEventPipe(t, hub, access, connections, identities, pipeCaller{user: servedUser}).waitClosed(t)
}

func TestTrafficStaysHiddenFromTheServedUserWhileTheActiveUserCannotBeRead(t *testing.T) {
	shortenActiveUserRetries(t)
	activeUserReadGrace = time.Minute
	servedUser := madeUpUserSID(t, "1001")
	service := servedService(t, servedUser)
	identities := injectIdentities(t)
	showTraffic(t)

	readable := make(chan struct{})
	readActiveUser = func() (*windows.SID, error) {
		select {
		case <-readable:
			return servedUser, nil
		default:
			return nil, windows.ERROR_ACCESS_DENIED
		}
	}
	hidden := make(chan struct{})
	refreshed := make(chan struct{})
	go func() {
		defer close(refreshed)
		service.access.refresh(context.Background(), service.onServedUserChange, func() {
			service.hideTraffic()
			close(hidden)
		})
	}()
	<-hidden

	served := startCommandPipe(t, service.access, service.commandConnections, identities, pipeCaller{user: servedUser})
	for _, command := range []string{
		`{"action":"set_conn_inspector","payload":{"enabled":true}}`,
		`{"action":"set_status_verbosity","payload":{"level":0}}`,
	} {
		if resp := served.send(t, command); resp.OK || resp.Error != trafficHiddenReply {
			t.Fatalf("%s: got %+v, want the refusal while the active user cannot be read", command, resp)
		}
		served = startCommandPipe(t, service.access, service.commandConnections, identities, pipeCaller{user: servedUser})
	}
	if resp := served.send(t, `{"action":"set_conn_inspector","payload":{"enabled":false}}`); !resp.OK {
		t.Fatalf("turning the inspector off was refused: %s", resp.Error)
	}
	administrator := startCommandPipe(t, service.access, service.commandConnections, identities, pipeCaller{user: madeUpUserSID(t, "500"), administrator: true})
	if resp := administrator.send(t, `{"action":"set_conn_inspector","payload":{"enabled":true}}`); !resp.OK {
		t.Fatalf("an administrator was refused: %s", resp.Error)
	}
	applyConnInspector(false)

	close(readable)
	<-refreshed
	if resp := served.send(t, `{"action":"set_conn_inspector","payload":{"enabled":true}}`); !resp.OK {
		t.Fatalf("the served user was still refused once the active user was read: %s", resp.Error)
	}
	if !connInspectEnabled.Load() {
		t.Fatal("the inspector stayed off")
	}
}

// recordEngineStops stands in for stopping a running engine and lists the
// engines a change of served user stopped.
func recordEngineStops(t *testing.T) *[]string {
	t.Helper()
	var stopped []string
	previous := stopRunningEngine
	stopRunningEngine = func(engineID string) { stopped = append(stopped, engineID) }
	t.Cleanup(func() { stopRunningEngine = previous })
	return &stopped
}

func startSession(access *pipeAccess, starter *windows.SID) {
	access.noteSession(pipeCommand{Action: "engine_start", Payload: json.RawMessage(`{"engineId":"xray"}`)}, pipeCaller{user: starter})
}

func TestSessionIsRecordedByItsStarterAndForgottenOnStop(t *testing.T) {
	starter := madeUpUserSID(t, "1001")
	access := servedAccess(t, starter)
	startSession(access, starter)
	if start := access.sessionStart.Load(); start == nil || start.engineID != "xray" || !start.starter.Equals(starter) {
		t.Fatalf("recorded %+v, want xray started by %s", start, starter)
	}
	access.noteSession(pipeCommand{Action: "engine_stop", Payload: json.RawMessage(`{"engineId":"xray"}`)}, pipeCaller{user: starter})
	if start := access.sessionStart.Load(); start != nil {
		t.Fatalf("still recorded after a stop: %+v", start)
	}
}

func TestSwitchToAnotherUserStopsTheSession(t *testing.T) {
	first := madeUpUserSID(t, "1001")
	stopped := recordEngineStops(t)
	service := servedService(t, first)
	startSession(service.access, first)

	service.access.changeServedUser(madeUpUserSID(t, "1002"), service.onServedUserChange)

	if !slices.Equal(*stopped, []string{"xray"}) {
		t.Fatalf("stopped %v, want the xray session", *stopped)
	}
}

func TestSameUserComingBackKeepsTheSession(t *testing.T) {
	first := madeUpUserSID(t, "1001")
	stopped := recordEngineStops(t)
	service := servedService(t, first)
	silenceAppPipeGrace(t, service.access)
	startSession(service.access, first)

	service.access.changeServedUser(nil, service.onServedUserChange)
	service.access.changeServedUser(first, service.onServedUserChange)

	if len(*stopped) != 0 {
		t.Fatalf("stopped %v, want the session kept", *stopped)
	}
	if !appPipeGracePending(service.access) {
		t.Fatal("coming back with no subscription left no grace")
	}
}

func TestAnotherUserAfterNobodyStopsTheSession(t *testing.T) {
	first := madeUpUserSID(t, "1001")
	stopped := recordEngineStops(t)
	service := servedService(t, first)
	startSession(service.access, first)

	service.access.changeServedUser(nil, service.onServedUserChange)
	if len(*stopped) != 0 {
		t.Fatalf("nobody served stopped %v", *stopped)
	}
	service.access.changeServedUser(madeUpUserSID(t, "1002"), service.onServedUserChange)

	if !slices.Equal(*stopped, []string{"xray"}) {
		t.Fatalf("stopped %v, want the xray session", *stopped)
	}
}

func TestSessionLocalSystemStartedOutlivesASwitch(t *testing.T) {
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	stopped := recordEngineStops(t)
	service := servedService(t, madeUpUserSID(t, "1001"))
	startSession(service.access, system)

	service.access.changeServedUser(madeUpUserSID(t, "1002"), service.onServedUserChange)

	if len(*stopped) != 0 {
		t.Fatalf("stopped %v, want the session kept", *stopped)
	}
}

func shortenAppPipeCloseGrace(t *testing.T, grace time.Duration) {
	t.Helper()
	previous := appPipeCloseGrace
	appPipeCloseGrace = grace
	t.Cleanup(func() { appPipeCloseGrace = previous })
}

// silenceAppPipeGrace cancels a grace that cleanup closing the last
// subscription would arm. Register it before the pipes, and after
// watchEngineStops, so the cancel runs once those pipes have closed.
func silenceAppPipeGrace(t *testing.T, access *pipeAccess) {
	t.Helper()
	t.Cleanup(func() {
		access.appPipes.mu.Lock()
		access.appPipes.disarmLocked()
		access.appPipes.mu.Unlock()
	})
}

func watchEngineStops(t *testing.T) <-chan string {
	t.Helper()
	stopped := make(chan string, 4)
	previous := stopRunningEngine
	stopRunningEngine = func(engineID string) {
		select {
		case stopped <- engineID:
		default:
		}
	}
	t.Cleanup(func() { stopRunningEngine = previous })
	return stopped
}

func waitForAppPipes(t *testing.T, access *pipeAccess, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var n int
	for time.Now().Before(deadline) {
		access.appPipes.mu.Lock()
		n = access.appPipes.n
		access.appPipes.mu.Unlock()
		if n == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("open app pipes = %d, want %d", n, want)
}

func appPipeGracePending(access *pipeAccess) bool {
	access.appPipes.mu.Lock()
	defer access.appPipes.mu.Unlock()
	return access.appPipes.timer != nil
}

func subscribeCounted(t *testing.T, client *eventPipeClient, access *pipeAccess, want int) {
	t.Helper()
	client.subscribe(t)
	waitForAppPipes(t, access, want)
}

func dropEventPipe(t *testing.T, client *eventPipeClient) {
	t.Helper()
	client.conn.Close()
	client.waitClosed(t)
}

func expectNoEngineStop(t *testing.T, stopped <-chan string, wait time.Duration) {
	t.Helper()
	select {
	case id := <-stopped:
		t.Fatalf("stopped %s", id)
	case <-time.After(wait):
	}
}

func waitEngineStop(t *testing.T, stopped <-chan string) string {
	t.Helper()
	select {
	case id := <-stopped:
		return id
	case <-time.After(5 * time.Second):
		t.Fatal("the session was not stopped")
	}
	return ""
}

func TestSessionStopsAfterTheAppEventPipeStaysClosed(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	client := startEventPipe(t, newServiceEventHub(), access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, access, 1)

	dropEventPipe(t, client)
	if !appPipeGracePending(access) {
		t.Fatal("the grace did not start")
	}
	select {
	case id := <-stopped:
		t.Fatalf("stopped %s as the pipe closed", id)
	default:
	}
	if id := waitEngineStop(t, stopped); id != "xray" {
		t.Fatalf("stopped %s, want the xray session", id)
	}
	if start := access.sessionStart.Load(); start != nil {
		t.Fatalf("the session stayed recorded: %+v", start)
	}
	if appPipeGracePending(access) {
		t.Fatal("the timer stayed recorded after it fired")
	}
}

func TestSessionStaysWhenTheAppEventPipeReconnects(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	hub := newServiceEventHub()
	connections := newEventPipeConnections()
	identities := injectIdentities(t)
	caller := pipeCaller{user: servedUser}
	client := startEventPipe(t, hub, access, connections, identities, caller)
	subscribeCounted(t, client, access, 1)

	dropEventPipe(t, client)
	if !appPipeGracePending(access) {
		t.Fatal("the grace did not start")
	}
	again := startEventPipe(t, hub, access, connections, identities, caller)
	subscribeCounted(t, again, access, 1)
	if appPipeGracePending(access) {
		t.Fatal("the grace stayed armed after the pipe came back")
	}
	expectNoEngineStop(t, stopped, grace+400*time.Millisecond)
	if start := access.sessionStart.Load(); start == nil || start.engineID != "xray" {
		t.Fatalf("the session is %+v, want xray still recorded", start)
	}
}

func TestSessionStaysWhileTheUserHasAnotherEventPipe(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	hub := newServiceEventHub()
	connections := newEventPipeConnections()
	identities := injectIdentities(t)
	caller := pipeCaller{user: servedUser}
	first := startEventPipe(t, hub, access, connections, identities, caller)
	second := startEventPipe(t, hub, access, connections, identities, caller)
	subscribeCounted(t, first, access, 1)
	subscribeCounted(t, second, access, 2)

	dropEventPipe(t, first)
	if appPipeGracePending(access) {
		t.Fatal("the grace started while another pipe of the user was open")
	}
	expectNoEngineStop(t, stopped, grace+400*time.Millisecond)

	dropEventPipe(t, second)
	if id := waitEngineStop(t, stopped); id != "xray" {
		t.Fatalf("stopped %s, want the xray session", id)
	}
}

func TestAnotherUsersEventPipeDoesNotKeepTheSession(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	hub := newServiceEventHub()
	connections := newEventPipeConnections()
	identities := injectIdentities(t)
	app := startEventPipe(t, hub, access, connections, identities, pipeCaller{user: servedUser})
	subscribeCounted(t, app, access, 1)
	admin := startEventPipe(t, hub, access, connections, identities, pipeCaller{user: madeUpUserSID(t, "500"), administrator: true})
	admin.subscribe(t)
	if !admin.receives(t, hub) {
		t.Fatal("the administrator received no event")
	}

	dropEventPipe(t, app)
	if !appPipeGracePending(access) {
		t.Fatal("the administrator's pipe kept the grace from starting")
	}
	if id := waitEngineStop(t, stopped); id != "xray" {
		t.Fatalf("stopped %s, want the xray session", id)
	}
}

func TestCommandPipeDoesNotKeepTheSession(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	identities := injectIdentities(t)
	commands := startCommandPipe(t, access, newCommandPipeConnections(), identities, pipeCaller{user: servedUser})
	if resp := commands.ping(t); !resp.OK {
		t.Fatalf("ping refused: %s", resp.Error)
	}
	events := startEventPipe(t, newServiceEventHub(), access, newEventPipeConnections(), identities, pipeCaller{user: servedUser})
	subscribeCounted(t, events, access, 1)

	dropEventPipe(t, events)
	if id := waitEngineStop(t, stopped); id != "xray" {
		t.Fatalf("stopped %s, want the xray session", id)
	}
	if resp := commands.ping(t); !resp.OK {
		t.Fatalf("the command pipe did not stay open: %s", resp.Error)
	}
}

func TestQuitStopsTheSessionBeforeTheEventPipeCloses(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	client := startEventPipe(t, newServiceEventHub(), access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, access, 1)
	access.noteSession(pipeCommand{Action: "engine_stop", Payload: json.RawMessage(`{"engineId":"xray"}`)}, pipeCaller{user: servedUser})
	if start := access.sessionStart.Load(); start != nil {
		t.Fatalf("the quit left the session recorded: %+v", start)
	}

	dropEventPipe(t, client)
	if appPipeGracePending(access) {
		t.Fatal("the grace started after the quit had cleared the session")
	}
	expectNoEngineStop(t, stopped, grace+400*time.Millisecond)
}

func TestServedUserChangeClosesTheEventPipeWithoutTheGraceStop(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	service := servedService(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, service.access)
	startSession(service.access, servedUser)
	client := startEventPipe(t, newServiceEventHub(), service.access, service.eventConnections, injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, service.access, 1)

	service.access.changeServedUser(nil, service.onServedUserChange)
	client.waitClosed(t)
	if appPipeGracePending(service.access) {
		t.Fatal("closing the pipe for a change of served user armed the grace")
	}
	expectNoEngineStop(t, stopped, grace+400*time.Millisecond)
	if start := service.access.sessionStart.Load(); start == nil || start.engineID != "xray" {
		t.Fatalf("the session is %+v, want it kept while nobody is served", start)
	}
}

func TestGraceDoesNotStopASessionStartedDuringIt(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	client := startEventPipe(t, newServiceEventHub(), access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, access, 1)
	dropEventPipe(t, client)
	if !appPipeGracePending(access) {
		t.Fatal("the grace did not start")
	}

	admin := pipeCaller{user: madeUpUserSID(t, "500"), administrator: true}
	if !access.runAdmitted(admin, func() {
		access.noteSession(pipeCommand{Action: "engine_start", Payload: json.RawMessage(`{"engineId":"mihomo"}`)}, admin)
	}) {
		t.Fatal("the start was not admitted")
	}
	expectNoEngineStop(t, stopped, grace+400*time.Millisecond)
	if start := access.sessionStart.Load(); start == nil || start.engineID != "mihomo" {
		t.Fatalf("the session is %+v, want the mihomo session started during the grace", start)
	}
}

func TestGraceStopHoldsOffAStart(t *testing.T) {
	const grace = 50 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	silenceAppPipeGrace(t, access)
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	entered := make(chan struct{})
	previous := stopRunningEngine
	stopRunningEngine = func(string) {
		close(entered)
		<-release
	}
	t.Cleanup(func() { stopRunningEngine = previous })
	startSession(access, servedUser)
	client := startEventPipe(t, newServiceEventHub(), access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, access, 1)
	dropEventPipe(t, client)

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the grace did not stop the session")
	}
	admitted := make(chan struct{})
	go func() {
		access.runAdmitted(pipeCaller{user: servedUser}, func() { close(admitted) })
	}()
	select {
	case <-admitted:
		t.Fatal("a start ran while the grace stop held the session")
	case <-time.After(200 * time.Millisecond):
	}
	free()
	select {
	case <-admitted:
	case <-time.After(5 * time.Second):
		t.Fatal("the start did not run after the grace stop")
	}
}

func TestServedUserChangeDisarmsTheGrace(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	service := servedService(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, service.access)
	startSession(service.access, servedUser)
	client := startEventPipe(t, newServiceEventHub(), service.access, service.eventConnections, injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, service.access, 1)
	dropEventPipe(t, client)
	if !appPipeGracePending(service.access) {
		t.Fatal("the grace did not start")
	}

	service.access.changeServedUser(nil, service.onServedUserChange)
	if appPipeGracePending(service.access) {
		t.Fatal("the change of served user left the grace armed")
	}
	expectNoEngineStop(t, stopped, grace+400*time.Millisecond)
	if start := service.access.sessionStart.Load(); start == nil || start.engineID != "xray" {
		t.Fatalf("the session is %+v, want it kept while nobody is served", start)
	}
}

func TestSessionStopsWhenTheStarterIsServedAgain(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	service := servedService(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, service.access)
	startSession(service.access, servedUser)
	client := startEventPipe(t, newServiceEventHub(), service.access, service.eventConnections, injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, service.access, 1)

	service.access.changeServedUser(nil, service.onServedUserChange)
	client.waitClosed(t)
	service.access.changeServedUser(servedUser, service.onServedUserChange)
	select {
	case id := <-stopped:
		if id != "xray" {
			t.Fatalf("stopped %s, want the xray session", id)
		}
	case <-time.After(grace + 700*time.Millisecond):
		t.Fatal("the session stayed up after the starter was served again with no subscription")
	}
	if start := service.access.sessionStart.Load(); start != nil {
		t.Fatalf("the session stayed recorded: %+v", start)
	}
}

func TestSessionRecordedWithoutASubscriptionStartsTheGrace(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	client := startEventPipe(t, newServiceEventHub(), access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, access, 1)
	dropEventPipe(t, client)
	if appPipeGracePending(access) {
		t.Fatal("the grace started before a session was recorded")
	}

	if !access.runAdmitted(pipeCaller{user: servedUser}, func() {
		startSession(access, servedUser)
	}) {
		t.Fatal("the start was not admitted")
	}
	if !appPipeGracePending(access) {
		t.Fatal("recording the session did not start the grace")
	}
	if id := waitEngineStop(t, stopped); id != "xray" {
		t.Fatalf("stopped %s, want the xray session", id)
	}
}

func TestRetiredPipeLeavesTheGraceArmed(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	caller := pipeCaller{user: servedUser}
	if !access.noteAppEventPipe(caller) {
		t.Fatal("the subscription was not counted")
	}
	access.finishAppEventPipe(caller)
	if !appPipeGracePending(access) {
		t.Fatal("the last pipe did not start the grace")
	}

	if !access.noteAppEventPipe(caller) {
		t.Fatal("the returning pipe was not counted")
	}
	if appPipeGracePending(access) {
		t.Fatal("the returning pipe left the grace armed")
	}
	access.finishAppEventPipe(caller)
	if !appPipeGracePending(access) {
		t.Fatal("a pipe the service retired left the grace disarmed")
	}
}

// stallOwnTrafficReader subscribes for own-traffic frames and stops reading
// until the hub drops the pipe. The queue holds 64, and the subscription
// already took one slot.
func stallOwnTrafficReader(t *testing.T, hub *serviceEventHub, access *pipeAccess, connections *pipeConnections, identities *fakeIdentities, caller pipeCaller) {
	t.Helper()
	client := startEventPipe(t, hub, access, connections, identities, caller)
	client.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.conn.Write([]byte{ownTrafficEventSubscription}); err != nil {
		t.Fatal(err)
	}
	waitForAppPipes(t, access, 1)
	for range 80 {
		hub.Publish(`{"type":"status","code":501}`)
	}
	hub.publish(ownTrafficInvalidationFrame, true)
	client.waitClosed(t)
}

func TestStalledEventReaderKeepsTheSessionWhenTheAppRedials(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	hub := newServiceEventHub()
	connections := newEventPipeConnections()
	identities := injectIdentities(t)
	caller := pipeCaller{user: servedUser}

	stallOwnTrafficReader(t, hub, access, connections, identities, caller)
	if !appPipeGracePending(access) {
		t.Fatal("the hub closing a stalled reader left no grace")
	}
	again := startEventPipe(t, hub, access, connections, identities, caller)
	subscribeCounted(t, again, access, 1)
	if appPipeGracePending(access) {
		t.Fatal("the grace stayed armed after the app redialed")
	}
	expectNoEngineStop(t, stopped, grace+400*time.Millisecond)
	if start := access.sessionStart.Load(); start == nil || start.engineID != "xray" {
		t.Fatalf("the session is %+v, want it kept after the redial", start)
	}
}

func TestStalledEventReaderStopsTheSessionWhenTheAppDoesNotRedial(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	access := servedAccess(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, access)
	startSession(access, servedUser)
	hub := newServiceEventHub()
	connections := newEventPipeConnections()
	identities := injectIdentities(t)
	caller := pipeCaller{user: servedUser}

	stallOwnTrafficReader(t, hub, access, connections, identities, caller)
	if !appPipeGracePending(access) {
		t.Fatal("the hub closing a stalled reader left no grace")
	}
	select {
	case id := <-stopped:
		t.Fatalf("stopped %s as the hub closed the pipe", id)
	default:
	}
	if id := waitEngineStop(t, stopped); id != "xray" {
		t.Fatalf("stopped %s, want the xray session", id)
	}
	if start := access.sessionStart.Load(); start != nil {
		t.Fatalf("the session stayed recorded: %+v", start)
	}
	if appPipeGracePending(access) {
		t.Fatal("the timer stayed recorded after it fired")
	}
}

func TestShutdownDisarmsTheGraceAndDoesNotArmAgain(t *testing.T) {
	const grace = 300 * time.Millisecond
	shortenAppPipeCloseGrace(t, grace)
	servedUser := madeUpUserSID(t, "1001")
	service := servedService(t, servedUser)
	stopped := watchEngineStops(t)
	silenceAppPipeGrace(t, service.access)
	startSession(service.access, servedUser)
	client := startEventPipe(t, newServiceEventHub(), service.access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, client, service.access, 1)
	dropEventPipe(t, client)
	if !appPipeGracePending(service.access) {
		t.Fatal("the grace did not start")
	}

	service.beginShutdown()
	if appPipeGracePending(service.access) {
		t.Fatal("shutdown left the grace armed")
	}
	expectNoEngineStop(t, stopped, grace+400*time.Millisecond)
	if start := service.access.sessionStart.Load(); start == nil || start.engineID != "xray" {
		t.Fatalf("the session is %+v, want the shutdown's own stop to be what ends it", start)
	}

	again := startEventPipe(t, newServiceEventHub(), service.access, newEventPipeConnections(), injectIdentities(t), pipeCaller{user: servedUser})
	subscribeCounted(t, again, service.access, 1)
	dropEventPipe(t, again)
	if appPipeGracePending(service.access) {
		t.Fatal("a pipe closing during shutdown started the grace")
	}
	expectNoEngineStop(t, stopped, grace+400*time.Millisecond)
}

type engineThatSwapsOnStatus struct {
	Engine
	swap func()
}

func (e engineThatSwapsOnStatus) IsRunning(*CoreController) int32 {
	e.swap()
	return glitchCoreResultError
}

func TestServiceOwnerStopDoesNotProbeTheOldEngine(t *testing.T) {
	for _, expiry := range []string{"another user", "app pipe gone"} {
		t.Run(expiry, func(t *testing.T) {
			user := madeUpUserSID(t, "1001")
			service := servedService(t, user)
			ctl := &CoreController{}
			replaceController(t, ctl)
			t.Cleanup(ctl.closeCurrent)
			ctl.standIn("xray", 0)
			probed := false
			original, installed := engineRegistry["xray"]
			engineRegistry["xray"] = engineThatSwapsOnStatus{swap: func() {
				probed = true
				ctl.standIn("mihomo", 1).tookOver = true
				ctl.sessionGen.Store(1)
			}}
			t.Cleanup(func() {
				if installed {
					engineRegistry["xray"] = original
				} else {
					delete(engineRegistry, "xray")
				}
			})
			start := &engineSessionStart{engineID: "xray", starter: user}
			service.access.sessionStart.Store(start)

			switch expiry {
			case "another user":
				service.access.changeServedUser(madeUpUserSID(t, "1002"), service.onServedUserChange)
			case "app pipe gone":
				service.access.appPipes.user = user
				service.access.appPipes.session = start
				service.access.stopSessionIfAppGone(0, user, start)
			}

			if probed {
				t.Error("selecting an engine for the stop probed its status")
			}
			if service.access.sessionStart.Load() != nil {
				t.Error("the expired owner was kept")
			}
			waitFor(t, "the owned session to close", func() bool { return ctl.current.Load() == nil })
		})
	}
}
