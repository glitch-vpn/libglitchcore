//go:build service && windows

package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

const pipeBufferSizeBytes = 64 * 1024

// maxCommandBytes bounds one command line. The largest real command is an
// engine_start whose request carries the app's config and routing, each under
// the app's 8 MiB payload cap, as a JSON string nested in JSON, where escaping
// can nearly double it.
var maxCommandBytes int64 = 32 << 20

// firstMessageTimeout is how long a connection may stay silent before its
// caller is known.
var firstMessageTimeout = 10 * time.Second

// Caps on the connections each pipe holds open, in total and for one account.
const (
	maxCommandConnections          = 32
	maxCommandConnectionsPerCaller = 8
	maxEventConnections            = 8
	maxEventConnectionsPerCaller   = 2
)

type serviceEventHub struct {
	mu          sync.RWMutex
	nextID      int
	subscribers map[int]*serviceEventSubscriber
}

// serviceEventQueueCap is the frames one subscriber may hold. The subscription's
// own-traffic frame, when there is one, takes a slot.
const serviceEventQueueCap = 64

type serviceEventSubscriber struct {
	mu         sync.Mutex
	queue      []string
	wake       chan struct{}
	closed     bool
	cancel     context.CancelFunc
	ownTraffic bool
}

const ownTrafficInvalidationFrame = `{"type":"` + ownTrafficInvalidationType + `"}`

var serviceOwnTrafficHub atomic.Pointer[serviceEventHub]

func publishOwnTrafficInvalidation() {
	if hub := serviceOwnTrafficHub.Load(); hub != nil {
		hub.publish(ownTrafficInvalidationFrame, true)
	}
}

func newServiceEventHub() *serviceEventHub {
	return &serviceEventHub{
		subscribers: make(map[int]*serviceEventSubscriber),
	}
}

func (h *serviceEventHub) addSubscriber(cancel context.CancelFunc, ownTraffic bool) (int, *serviceEventSubscriber) {
	h.mu.Lock()
	defer h.mu.Unlock()
	id := h.nextID
	h.nextID++
	subscriber := &serviceEventSubscriber{
		wake:       make(chan struct{}, 1),
		cancel:     cancel,
		ownTraffic: ownTraffic,
	}
	if ownTraffic {
		subscriber.queue = []string{ownTrafficInvalidationFrame}
	}
	h.subscribers[id] = subscriber
	return id, subscriber
}

func (h *serviceEventHub) removeSubscriber(id int) {
	h.mu.Lock()
	subscriber, ok := h.subscribers[id]
	if ok {
		delete(h.subscribers, id)
	}
	h.mu.Unlock()
	if ok {
		subscriber.close()
	}
}

func (h *serviceEventHub) Publish(msg string) int {
	return h.publish(msg, false)
}

func (h *serviceEventHub) publish(msg string, ownTraffic bool) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	n := 0
	for _, subscriber := range h.subscribers {
		if ownTraffic && !subscriber.ownTraffic {
			continue
		}
		if subscriber.push(msg) {
			n++
		}
	}
	return n
}

// push queues msg. A traffic-block event replaces an older one still queued
// and keeps notKept from the one it replaces, so that notice is still sent.
// A full queue sheds its oldest connection, statistics or log event. With none
// of those left, another of them is dropped, and any other event ends the
// subscription: a client told of a gap asks for the replay, one that is not
// goes on with a state that is no longer true.
func (s *serviceEventSubscriber) push(msg string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if serviceEventIsTrafficBlock(msg) {
		for i, queued := range s.queue {
			if serviceEventIsTrafficBlock(queued) {
				s.queue[i] = serviceEventKeepingNotKept(queued, msg)
				s.notify()
				return true
			}
		}
	}
	if len(s.queue) >= serviceEventQueueCap {
		oldest := slices.IndexFunc(s.queue, serviceEventMayBeShed)
		if oldest < 0 {
			if !serviceEventMayBeShed(msg) {
				s.cancel()
			}
			return false
		}
		s.queue = slices.Delete(s.queue, oldest, oldest+1)
	}
	s.queue = append(s.queue, msg)
	s.notify()
	return true
}

func serviceEventMayBeShed(msg string) bool {
	code, _, ok := serviceEventParts(msg)
	return ok && (code == StatsEvent || code == StatsError || describesTraffic(code))
}

func (s *serviceEventSubscriber) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *serviceEventSubscriber) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.notify()
}

func (s *serviceEventSubscriber) next(ctx context.Context) (string, bool) {
	for {
		s.mu.Lock()
		if len(s.queue) > 0 {
			msg := s.queue[0]
			s.queue = s.queue[1:]
			s.mu.Unlock()
			if serviceEventIsOfAPastRecording(msg) {
				continue
			}
			return msg, true
		}
		if s.closed {
			s.mu.Unlock()
			return "", false
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return "", false
		case <-s.wake:
		}
	}
}

// ackStoredTrafficBlockNotKept runs after a client has been written a 601
// that says notKept. A test replaces it and must not open the engine.
var ackStoredTrafficBlockNotKept = acknowledgeStoredTrafficBlockNotKept

func serviceEventIsTrafficBlock(msg string) bool {
	code, _, ok := serviceEventParts(msg)
	return ok && code == TrafficBlockEvent
}

func serviceEventIsOfAPastRecording(msg string) bool {
	code, message, ok := serviceEventParts(msg)
	if !ok || code != ConnEvent {
		return false
	}
	number, ok := recordingOf(message)
	return ok && number != 0 && number != connInspectEnabled.recording()
}

func serviceEventNotKept(msg string) bool {
	code, message, ok := serviceEventParts(msg)
	return ok && code == TrafficBlockEvent && trafficBlockNoticeHasNotKept(message)
}

func serviceEventParts(msg string) (int32, string, bool) {
	var evt serviceStatusEvent
	if err := json.Unmarshal([]byte(msg), &evt); err != nil {
		return 0, "", false
	}
	return evt.Code, evt.Message, true
}

// serviceEventKeepingNotKept copies notKept onto msg when queued carried it.
// A later 601 must not replace the one-time notice before a client reads it.
func serviceEventKeepingNotKept(queued, msg string) string {
	if !serviceEventNotKept(queued) || serviceEventNotKept(msg) {
		return msg
	}
	var evt serviceStatusEvent
	if err := json.Unmarshal([]byte(msg), &evt); err != nil || evt.Code != TrafficBlockEvent {
		return msg
	}
	var inner trafficBlockEvent
	if err := json.Unmarshal([]byte(evt.Message), &inner); err != nil {
		return msg
	}
	inner.NotKept = true
	raw, err := json.Marshal(inner)
	if err != nil {
		return msg
	}
	evt.Message = string(raw)
	out, err := json.Marshal(evt)
	if err != nil {
		return msg
	}
	return string(out)
}

// Subscribe ends with the connection: closing it is how a subscriber is
// dropped, with whatever was queued for it.
func (h *serviceEventHub) Subscribe(ctx context.Context, conn net.Conn, ownTraffic bool) {
	ctx, cancel := context.WithCancel(ctx)
	id, subscriber := h.addSubscriber(cancel, ownTraffic)
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	go func() {
		defer func() {
			cancel()
			h.removeSubscriber(id)
			conn.Close()
		}()
		for {
			msg, ok := subscriber.next(ctx)
			if !ok {
				return
			}
			if _, err := io.WriteString(conn, msg+"\n"); err != nil {
				return
			}
			// The mark stays until a client has the notice. A write that
			// fails, or a 601 still only queued, leaves it for the next one.
			if serviceEventNotKept(msg) {
				go ackStoredTrafficBlockNotKept()
			}
		}
	}()
}

type serviceStatusEvent struct {
	Type      string `json:"type"`
	Code      int32  `json:"code"`
	Message   string `json:"message"`
	Timestamp string `json:"ts"`
}

type pipeCommand struct {
	Action  string          `json:"action"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

type pipeResponse struct {
	OK    bool        `json:"ok"`
	Error string      `json:"error,omitempty"`
	Data  interface{} `json:"data,omitempty"`
	// keepsSession: the command does not change ownership of the session.
	keepsSession bool
	// pass takes the connection over from the command loop, and answers itself.
	pass *fetchPass
	// pings do too.
	pings *servicePings
	// linkRelay does too.
	linkRelay *serviceLinkRelay
}

type glitchService struct {
	hub                *serviceEventHub
	access             *pipeAccess
	commandConnections *pipeConnections
	eventConnections   *pipeConnections
}

func newGlitchService() *glitchService {
	return &glitchService{
		hub:                newServiceEventHub(),
		access:             newPipeAccess(),
		commandConnections: newPipeConnections(maxCommandConnections, maxCommandConnectionsPerCaller),
		eventConnections:   newPipeConnections(maxEventConnections, maxEventConnectionsPerCaller),
	}
}

func runServiceMain() {
	// repair deletes the traffic block and exits. It is the escape that needs
	// neither the service nor the network, run elevated from a shortcut.
	if len(os.Args) > 1 && os.Args[1] == "repair" {
		if err := repairTrafficBlock(); err != nil {
			log.Printf("repair: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	svc := newGlitchService()
	if err := svc.Run(); err != nil {
		log.Fatalf("glitch service run failed: %v", err)
	}
}

func (s *glitchService) Run() error {
	return svc.Run(serviceName, s)
}

// maintainTrafficBlock reads a block left from the last boot and reports it.
// A transient failure to open the engine is retried until the service stops;
// it does not mark the block as something a later change cannot remove.
func maintainTrafficBlock(ctx context.Context) {
	delay := time.Second
	for ctx.Err() == nil {
		if err := performTrafficBlockSync(); err == nil {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if delay < 30*time.Second {
			delay *= 2
		}
	}
}

func (s *glitchService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (svcSpecificEC bool, exitCode uint32) {
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serviceOwnTrafficHub.Store(s.hub)
	defer serviceOwnTrafficHub.CompareAndSwap(s.hub, nil)
	Initialize()
	trafficBlockObserved = readInstalledTrafficBlock
	trafficBlockStored = readStoredTrafficBlock
	KeepDesktopAdapter()
	defer func() {
		// The adapter goes after the session on it, not from under it.
		// The traffic block stays: a service stop is not the switch.
		if engineID := ActiveEngineID(); engineID != "" {
			stopRunningEngine(engineID)
		}
		CloseDesktopAdapter()
	}()
	setStatusSink(func(code int32, message string) {
		if code == OwnTrafficEvent {
			return
		}
		evt := serviceStatusEvent{
			Type:      "status",
			Code:      code,
			Message:   message,
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		}
		if b, err := json.Marshal(evt); err == nil {
			s.hub.Publish(string(b))
		}
	})
	trafficBlockMu.Lock()
	blockAdapter.os = serviceTrafficBlockAdapterOS()
	trafficBlockMu.Unlock()
	trafficBlockDone := make(chan struct{})
	go func() {
		defer close(trafficBlockDone)
		watchTrafficBlock(ctx, maintainTrafficBlock)
	}()
	defer func() {
		cancel()
		<-trafficBlockDone
		trafficBlockMu.Lock()
		disarmTrafficBlockWaitLocked()
		sessionReplace.end("the service stops")
		if err := blockAdapter.unpark(); err != nil {
			logfmt.Errorf("[traffic] close kill switch adapter: %v", err)
		}
		blockAdapter = trafficBlockAdapter{}
		trafficBlockMu.Unlock()
	}()

	// A service without a folder of its own answers every start with a
	// refusal, and still serves the rest.
	if root, err := serviceHomeRoot(); err != nil {
		logfmt.Errorf("[service] cannot locate the data folder: %v", err)
	} else if owners, err := serviceHomeOwners(); err != nil {
		logfmt.Errorf("[service] cannot name the data folder's owners: %v", err)
	} else if home, err := prepareServiceHome(root, serviceHomeSDDL, owners); err != nil {
		logfmt.Errorf("[service] cannot take the data folder: %v", err)
	} else {
		serviceDataHome = home
	}

	// One read only: retries wait for the Running status, which the service
	// manager expects soon.
	if user, err := readActiveUser(); err == nil {
		s.access.changeServedUser(user, s.onServedUserChange)
	}
	commandPipe, eventPipe, err := openServicePipes(s.access)
	if err != nil {
		logfmt.Errorf("[service] cannot open the pipes: %v", err)
		return true, 1
	}
	closePipes := func() {
		commandPipe.listener.Close()
		eventPipe.listener.Close()
	}
	go followServedUser(ctx, commandPipe, s.access)
	go followServedUser(ctx, eventPipe, s.access)
	go serveCommandPipe(ctx, commandPipe.listener, s.access, s.commandConnections)
	go serveEventPipe(ctx, eventPipe.listener, s.hub, s.access, s.eventConnections)
	// A service whose names nobody can find serves nobody.
	if err := publishServicePipes(servicePipesLocation, servicePipeNames{command: commandPipe.name, event: eventPipe.name}); err != nil {
		logfmt.Errorf("[service] cannot publish the pipe names: %v", err)
		s.beginShutdown()
		cancel()
		closePipes()
		return true, 1
	}

	// A change of served user waits for the commands in flight, and a failed
	// read of the active user is retried, so both run apart from the loop that
	// answers the service manager.
	refreshes := make(chan struct{}, 1)
	refreshDone := make(chan struct{})
	go func() {
		defer close(refreshDone)
		for {
			select {
			case <-ctx.Done():
				return
			case <-refreshes:
				s.access.refresh(ctx, s.onServedUserChange, s.onActiveUserUnreadable)
			}
		}
	}()
	requestRefresh := func() {
		select {
		case refreshes <- struct{}{}:
		default:
		}
	}
	// The names are withdrawn while the pipes are still held, so no name stays
	// published that nobody holds.
	defer func() {
		s.beginShutdown()
		if err := withdrawServicePipes(servicePipesLocation); err != nil {
			logfmt.Errorf("[service] cannot withdraw the pipe names: %v", err)
		}
		cancel()
		closePipes()
		<-refreshDone
	}()

	s.answerServiceManager(ctx, cancel, r, changes, requestRefresh)
	return
}

// answerServiceManager reports the service as running and answers until it is
// told to stop or ctx ends. The service manager waits for each answer, so until
// the stop nothing here waits for a lock that a command can hold for long.
func (s *glitchService) answerServiceManager(ctx context.Context, cancel context.CancelFunc, r <-chan svc.ChangeRequest, changes chan<- svc.Status, requestRefresh func()) {
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange | svc.AcceptPowerEvent}
	// A logon before session changes were accepted sends no notice.
	requestRefresh()

	for {
		select {
		case <-ctx.Done():
			return
		case c := <-r:
			switch c.Cmd {
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				// First, as beginShutdown waits for the commands in flight.
				endFetchPass()
				// Before cancel, so a pipe closing on the way down does not arm a grace
				// that races the shutdown's own stop.
				s.beginShutdown()
				cancel()
				return
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.SessionChange:
				requestRefresh()
			case svc.PowerEvent:
				onPowerEvent(c.EventType)
			default:
			}
		}
	}
}

// onServedUserChange runs under the write lock of the change, so none of it
// races a command: what shows the traffic goes, a session another user
// started stops, and so do the connections of a caller no longer admitted.
// A grace armed for the previous user does not carry across the change.
func (s *glitchService) onServedUserChange() {
	s.hideTraffic()
	s.access.disarmAppPipeGrace()
	s.stopSessionOfAnotherUser()
	endReplaceHold("another user is served")
	endFetchPass()
	endPings() // an administrator's pipe outlives the change
	s.access.armAppPipeGraceIfStarterUnsubscribed()
	s.commandConnections.closeNotAdmitted(s.access.admitsLocked)
	s.eventConnections.closeNotAdmitted(s.access.admitsLocked)
}

func (s *glitchService) onActiveUserUnreadable() {
	s.hideTraffic()
	endFetchPass()
	endPings()
}

// beginShutdown disarms the app-pipe grace before the pipes close. The
// shutdown stops the engine on its own.
func (s *glitchService) beginShutdown() {
	s.access.stopAppPipeWatch()
}

// stopSessionOfAnotherUser stops the session another account started once a
// different user is served, so the new user starts with the tunnel off. Nobody
// served stops nothing, so the same user coming back finds it running, and a
// session LocalSystem started belongs to no user.
func (s *glitchService) stopSessionOfAnotherUser() {
	start := s.access.sessionStart.Load()
	served := s.access.servedUser
	if start == nil || served == nil || start.starter.Equals(served) || start.starter.IsWellKnown(windows.WinLocalSystemSid) {
		return
	}
	logfmt.Warnf("[service] stopping the %s session %s started: %s is served now", start.engineID, start.starter, served)
	s.access.sessionStart.CompareAndSwap(start, nil)
	stopRunningEngine(start.engineID)
}

// stopRunningEngine stops the owned session, whichever engine runs it after
// a handover.
var stopRunningEngine = func(engineID string) {
	ctl := globalController.Load()
	if ctl == nil {
		return
	}
	runFFICall(func() int32 {
		return ctl.stopOwnedSession(engineID)
	})
}

// turn keeps a handover from changing the engine between selecting the
// session and ending it.
func (ctl *CoreController) stopOwnedSession(engineID string) int32 {
	ctl.turn.Lock()
	defer ctl.turn.Unlock()
	if current := ctl.current.Load(); current != nil {
		engineID = current.engine
	} else if !ctl.engaged(engineID) {
		for id := range engineRegistry {
			if ctl.engaged(id) {
				engineID = id
				break
			}
		}
	}
	if !ctl.engaged(engineID) {
		return glitchCoreResultError
	}
	noteReplaceStop()
	return ctl.stopSessionLocked(engineID)
}

// hideTraffic turns off what describes the tunnel's traffic, and drops what
// was emitted of it but not yet delivered.
func (s *glitchService) hideTraffic() {
	applyConnInspector(false)
	applyStatusVerbosity(-1)
	deferredStatus.dropTrafficEvents()
}

func servicePipeConfig(servedUser *windows.SID, messageMode bool) *winio.PipeConfig {
	return &winio.PipeConfig{
		SecurityDescriptor: servicePipeSDDL(servedUser),
		MessageMode:        messageMode,
		InputBufferSize:    pipeBufferSizeBytes,
		OutputBufferSize:   pipeBufferSizeBytes,
	}
}

// servicePipe is held for the service's whole life: a listener closed even for
// a moment frees its name for any account to take.
type servicePipe struct {
	name     string
	listener net.Listener
	changed  <-chan struct{} // of the served user the descriptor was made for
}

func listenServicePipe(name string, access *pipeAccess, messageMode bool) (servicePipe, error) {
	servedUser, changed := access.current()
	listener, err := winio.ListenPipe(name, servicePipeConfig(servedUser, messageMode))
	if err != nil {
		return servicePipe{}, err
	}
	return servicePipe{name: name, listener: listener, changed: changed}, nil
}

const servicePipeOpenAttempts = 5

var drawServicePipeNames = newServicePipeNames

// openServicePipes listens under fresh names, and draws new ones when a name
// is taken: anyone may create a pipe under a name nobody holds, and the names
// are published only once both are held.
func openServicePipes(access *pipeAccess) (command, event servicePipe, err error) {
	for attempt := 0; attempt < servicePipeOpenAttempts; attempt++ {
		var names servicePipeNames
		if names, err = drawServicePipeNames(); err != nil {
			return
		}
		if command, err = listenServicePipe(names.command, access, true); err != nil {
			logfmt.Warnf("[service] %s listen error: %v", names.command, err)
			continue
		}
		if event, err = listenServicePipe(names.event, access, false); err != nil {
			logfmt.Warnf("[service] %s listen error: %v", names.event, err)
			command.listener.Close()
			continue
		}
		return command, event, nil
	}
	return
}

// followServedUser rewrites the pipe's descriptor in place after each change
// of served user, retrying a failed rewrite until it holds: until then the
// descriptor still lets the previous user open the pipe, though no longer use
// it.
func followServedUser(ctx context.Context, pipe servicePipe, access *pipeAccess) {
	changed := pipe.changed
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
		for {
			var servedUser *windows.SID
			servedUser, changed = access.current()
			err := setPipeDescriptor(pipe.name, servicePipeSDDL(servedUser))
			if err == nil {
				break
			}
			logfmt.Errorf("[service] cannot rewrite the descriptor of %s: %v", pipe.name, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
}

type pipeConnection struct {
	conn   net.Conn
	caller atomic.Pointer[pipeCaller] // nil until the caller is read
	// retired is set when the service itself closes the connection, because
	// the caller is no longer admitted. The app did not go away.
	retired atomic.Bool
}

// pipeConnections holds one pipe's open connections, at most maxTotal of them
// and maxPerCaller for any one account.
type pipeConnections struct {
	mu           sync.Mutex
	open         map[*pipeConnection]struct{}
	maxTotal     int
	maxPerCaller int
}

func newPipeConnections(maxTotal, maxPerCaller int) *pipeConnections {
	return &pipeConnections{open: make(map[*pipeConnection]struct{}), maxTotal: maxTotal, maxPerCaller: maxPerCaller}
}

func (c *pipeConnections) add(conn net.Conn) (*pipeConnection, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.open) >= c.maxTotal {
		return nil, false
	}
	connection := &pipeConnection{conn: conn}
	c.open[connection] = struct{}{}
	return connection, true
}

// identify records who is on connection, unless that account already holds
// maxPerCaller connections.
func (c *pipeConnections) identify(connection *pipeConnection, caller pipeCaller) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	held := 0
	for other := range c.open {
		if known := other.caller.Load(); known != nil && known.user.Equals(caller.user) {
			held++
		}
	}
	if held >= c.maxPerCaller {
		return false
	}
	connection.caller.Store(&caller)
	return true
}

func (c *pipeConnections) remove(connection *pipeConnection) {
	c.mu.Lock()
	delete(c.open, connection)
	c.mu.Unlock()
}

// closeNotAdmitted closes every connection whose caller is not known yet or is
// no longer admitted. It runs within a change of served user, under its write
// lock, with admits reading that state without locking it again.
func (c *pipeConnections) closeNotAdmitted(admits func(pipeCaller) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for connection := range c.open {
		if caller := connection.caller.Load(); caller == nil || !admits(*caller) {
			// Before Close, so the handler still sees it when Read returns.
			connection.retired.Store(true)
			connection.conn.Close()
		}
	}
}

func serveCommandPipe(ctx context.Context, listener net.Listener, access *pipeAccess, connections *pipeConnections) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logfmt.Errorf("[service] command pipe accept error: %v", err)
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			handleCommandConnection(ctx, c, access, connections)
		}(conn)
	}
}

func serveEventPipe(ctx context.Context, listener net.Listener, hub *serviceEventHub, access *pipeAccess, connections *pipeConnections) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logfmt.Errorf("[service] event pipe accept error: %v", err)
			continue
		}
		go handleEventConnection(ctx, conn, hub, access, connections)
	}
}

// handleEventConnection subscribes a caller once it has written its first
// byte, which is what lets the service read who it is.
func handleEventConnection(ctx context.Context, conn net.Conn, hub *serviceEventHub, access *pipeAccess, connections *pipeConnections) {
	defer conn.Close()
	connection, ok := connections.add(conn)
	if !ok {
		logfmt.Warnf("[service] refused an event connection: %d are open", connections.maxTotal)
		return
	}
	defer connections.remove(connection)

	conn.SetReadDeadline(time.Now().Add(firstMessageTimeout))
	var subscription [1]byte
	if _, err := io.ReadFull(conn, subscription[:]); err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{})
	caller, err := identifyPipeClient(conn)
	if err != nil {
		logfmt.Errorf("[service] cannot identify an event pipe client: %v", err)
		return
	}
	if !connections.identify(connection, caller) {
		logfmt.Warnf("[service] refused an event connection from %s: it holds %d connections", caller.user, connections.maxPerCaller)
		return
	}

	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()
	// Legacy clients send a newline and interpret every frame as a status.
	// The count is taken before admission returns, so a pipe already retired
	// cannot disarm a grace and then leave without one.
	counted := false
	if !access.runAdmitted(caller, func() {
		if connection.retired.Load() {
			return
		}
		hub.Subscribe(sessionCtx, conn, subscription[0] == ownTrafficEventSubscription)
		counted = access.noteAppEventPipe(caller)
	}) {
		logfmt.Warnf("[service] refused an event subscriber %s", caller.user)
		return
	}
	if counted {
		defer access.finishAppEventPipe(caller)
		if process, err := pipeClientProcess(conn); err != nil {
			logfmt.Errorf("[service] cannot tell the app's process: %v", err)
		} else {
			appProcesses.add(process)
			defer appProcesses.remove(process)
		}
	}
	// A client that only attaches still hears the block WFP has now.
	if trafficBlockObserved != nil {
		if ctl := globalController.Load(); ctl != nil {
			ctl.replayTrafficBlock()
		}
	}
	buf := make([]byte, 1)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

var identifyPipeClient = pipeClientIdentity

// handleCommandConnection checks the caller on every command, since the served
// user can change while a connection stays open.
func handleCommandConnection(ctx context.Context, conn net.Conn, access *pipeAccess, connections *pipeConnections) {
	defer conn.Close()
	connection, ok := connections.add(conn)
	if !ok {
		logfmt.Warnf("[service] refused a command connection: %d are open", connections.maxTotal)
		return
	}
	defer connections.remove(connection)
	connCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		<-connCtx.Done()
		conn.Close()
	}()

	limited := &io.LimitedReader{R: conn, N: maxCommandBytes}
	reader := bufio.NewReader(limited)
	emitter := json.NewEncoder(conn)

	emit := func(resp pipeResponse) bool {
		if err := emitter.Encode(resp); err != nil {
			logfmt.Errorf("[service] write response error: %v", err)
			return false
		}
		return true
	}
	refuse := func(caller *pipeCaller) {
		logfmt.Warnf("[service] refused a command from %s", caller.user)
		emit(pipeResponse{OK: false, Error: accessDeniedReply})
	}

	conn.SetReadDeadline(time.Now().Add(firstMessageTimeout))
	if _, err := reader.Peek(1); err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{})
	// The first byte is enough to read who is calling, so a caller who is not
	// admitted is refused before the service buffers a whole command.
	identity, err := identifyPipeClient(conn)
	if err != nil {
		logfmt.Errorf("[service] cannot identify a command pipe client: %v", err)
		emit(pipeResponse{OK: false, Error: accessDeniedReply})
		return
	}
	caller := &identity
	if !connections.identify(connection, identity) {
		logfmt.Warnf("[service] refused a command connection from %s: it holds %d connections", caller.user, connections.maxPerCaller)
		emit(pipeResponse{OK: false, Error: tooManyConnectionsReply})
		return
	}

	for {
		if !access.admits(*caller) {
			refuse(caller)
			return
		}
		limited.N = maxCommandBytes
		line, err := reader.ReadBytes('\n')
		if limited.N == 0 && err != nil {
			emit(pipeResponse{OK: false, Error: fmt.Sprintf("a command is limited to %d bytes", maxCommandBytes)})
			return
		}
		if err != nil && (!errors.Is(err, io.EOF) || len(bytes.TrimSpace(line)) == 0) {
			return
		}

		var cmd pipeCommand
		if err := json.Unmarshal(line, &cmd); err != nil {
			emit(pipeResponse{OK: false, Error: fmt.Sprintf("decode error: %v", err)})
			return
		}

		var resp pipeResponse
		if !access.runAdmitted(*caller, func() {
			if turnsTrafficOn(cmd) && !access.mayShowTrafficLocked(*caller) {
				resp = pipeResponse{OK: false, Error: trafficHiddenReply}
				return
			}
			resp = access.dispatch(cmd, *caller)
		}) {
			refuse(caller)
			return
		}
		if resp.pass != nil {
			// What the caller wrote behind the command came before the answer.
			if reader.Buffered() > 0 {
				resp.pass.release()
				return
			}
			resp.pass.serve(connCtx, conn, func(resp pipeResponse) { emit(resp) })
			return
		}
		if resp.pings != nil {
			if reader.Buffered() > 0 {
				return // the client has ended the run already
			}
			resp.pings.serve(connCtx, conn, emit)
			return
		}
		if resp.linkRelay != nil {
			if reader.Buffered() > 0 {
				resp.linkRelay.release()
				return
			}
			resp.linkRelay.serve(connCtx, conn, emit)
			return
		}
		if !emit(resp) || errors.Is(err, io.EOF) {
			return
		}
	}
}

func startEngine(ctl *CoreController, raw json.RawMessage) pipeResponse {
	var payload struct {
		EngineID      string `json:"engineId"`
		Request       string `json:"request"`
		MTU           int    `json:"mtu"`
		UDPTimeoutSec int    `json:"udpTimeoutSec"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return pipeResponse{OK: false, Error: fmt.Sprintf("invalid payload: %v", err)}
	}
	var req EngineStartRequest
	if err := json.Unmarshal([]byte(payload.Request), &req); err != nil {
		return pipeResponse{OK: false, Error: fmt.Sprintf("invalid request: %v", err)}
	}
	if proxyWithoutCredentials(req) {
		return pipeResponse{OK: false, Error: proxyWithoutCredentialsReply}
	}
	refusal, taken := stageGeoAssets(ctl, &req)
	if !taken {
		return sessionChangeResponse(glitchCoreResultReplace)
	}
	if refusal != "" {
		if sessionSwapAsked(req) {
			return sessionChangeResponse(ctl.refuseChange(payload.EngineID, req.Opts, refusal))
		}
		return pipeResponse{OK: false, Error: refusal}
	}
	req.tunMTU, req.tunUDPTimeoutSec = payload.MTU, payload.UDPTimeoutSec
	// In the service build useServiceIPC is false, so engineStart runs
	// locally and dispatches to the engine's own Handle*Start.
	result := runFFICall(func() int32 {
		return ctl.engineStart(payload.EngineID, req)
	})
	if sessionSwapAsked(req) {
		return sessionChangeResponse(result)
	}
	if result != glitchCoreResultSuccess {
		return pipeResponse{OK: false, Error: fmt.Sprintf("engine %q start failed: code %d", payload.EngineID, result)}
	}
	return pipeResponse{OK: true}
}

// sessionChangeResponse carries the result of a start with sessionSwapOption,
// whose events say the rest.
func sessionChangeResponse(result int32) pipeResponse {
	return pipeResponse{OK: true, Data: map[string]int32{"result": result}, keepsSession: true}
}

func stopEngine(engineID string) pipeResponse {
	ctl := globalController.Load()
	if ctl == nil {
		return pipeResponse{OK: false, Error: "controller not initialized"}
	}
	result := runFFICall(func() int32 {
		return ctl.engineStop(engineID)
	})
	if result != glitchCoreResultSuccess {
		return pipeResponse{OK: false, Error: fmt.Sprintf("engine %q stop failed: code %d", engineID, result)}
	}
	return pipeResponse{OK: true}
}

// turnsTrafficOn is true of a command that would show the tunnel's traffic:
// the connection inspector turned on, or logging at any level.
func turnsTrafficOn(cmd pipeCommand) bool {
	switch strings.ToLower(strings.TrimSpace(cmd.Action)) {
	case "set_conn_inspector":
		var payload struct {
			Enabled bool `json:"enabled"`
		}
		return json.Unmarshal(cmd.Payload, &payload) == nil && payload.Enabled
	case "set_status_verbosity":
		var payload struct {
			Level int `json:"level"`
		}
		return json.Unmarshal(cmd.Payload, &payload) == nil && payload.Level >= 0
	}
	return false
}

// dispatchCommand runs under pipeAccess's read lock (runAdmitted), which a
// change of served user waits for. Session commands also hold sessionCommands
// so staging, registration and the ownership record stay in order.
func dispatchCommand(cmd pipeCommand) pipeResponse {
	ctl := globalController.Load()
	if ctl == nil {
		return pipeResponse{OK: false, Error: "controller not initialized"}
	}

	action := strings.ToLower(strings.TrimSpace(cmd.Action))
	switch action {
	case "ping":
		return pipeResponse{OK: true, Data: map[string]any{"message": "pong", "sessionSwap": sessionSwapSupported, "sessionSwapId": sessionSwapSupported, "sessionSwapOf": sessionSwapSupported, "sessionSwapMayLack": sessionSwapSupported}}
	case "engine_start":
		response := startEngine(ctl, cmd.Payload)
		if !response.OK {
			endReplaceHold("the start was refused")
		}
		return response
	case "engine_stop":
		var payload struct {
			EngineID string `json:"engineId"`
		}
		if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid payload: %v", err)}
		}
		return stopEngine(payload.EngineID)
	case "engine_status":
		var payload struct {
			EngineID string `json:"engineId"`
		}
		if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid payload: %v", err)}
		}
		if payload.EngineID == "" {
			return pipeResponse{OK: true, Data: map[string]string{"engineId": ctl.activeEngineID()}}
		}
		running := ctl.engineIsRunning(payload.EngineID) == glitchCoreResultSuccess
		return pipeResponse{OK: true, Data: map[string]bool{"running": running}}
	case "set_status_verbosity":
		var payload struct {
			Level int `json:"level"`
		}
		if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid payload: %v", err)}
		}
		applyStatusVerbosity(payload.Level)
		return pipeResponse{OK: true}
	case "set_conn_inspector":
		var payload struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid payload: %v", err)}
		}
		applyConnInspector(payload.Enabled)
		return pipeResponse{OK: true, Data: map[string]any{"recording": connInspectEnabled.recording()}}
	case "set_memory_limit":
		var payload struct {
			Bytes int64 `json:"bytes"`
		}
		if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid payload: %v", err)}
		}
		applyMemoryLimit(payload.Bytes)
		return pipeResponse{OK: true}
	case "listen_stats":
		var payload struct {
			IntervalMS int `json:"interval_ms"`
		}
		if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid payload: %v", err)}
		}
		if payload.IntervalMS <= 0 {
			return pipeResponse{OK: false, Error: "interval_ms must be > 0"}
		}
		ctl.startStats(time.Duration(payload.IntervalMS) * time.Millisecond)
		return pipeResponse{OK: true}
	case "stop_stats":
		ctl.stopStats()
		return pipeResponse{OK: true}
	case "replay_session":
		ctl.replaySession()
		return pipeResponse{OK: true, Data: map[string]bool{"sessionSnapshot": true}}
	case "replay_traffic_block":
		ctl.replayTrafficBlock()
		return pipeResponse{OK: true}
	case "fetch_pass":
		return admitFetchPass(ctl, cmd.Payload)
	case "measure_pings":
		return admitPings(cmd.Payload)
	case "link_relay":
		return admitLinkRelay(ctl, cmd.Payload)
	case "sync_traffic_block":
		// Repair asks for it, and is the way out of every block.
		endReplaceHold("the traffic block was repaired")
		if err := performTrafficBlockSync(); err != nil {
			return pipeResponse{OK: false, Error: logfmt.Scrub(err.Error())}
		}
		return pipeResponse{OK: true}
	case "set_traffic_block":
		var payload struct {
			Request string `json:"request"`
		}
		if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid payload: %v", err)}
		}
		var request trafficBlockRequest
		if err := json.Unmarshal([]byte(payload.Request), &request); err != nil {
			if errors.Is(err, errTrafficBlockNeedsOn) || errors.Is(err, errTrafficBlockKeepWindow) || errors.Is(err, errReplaceHold) {
				return pipeResponse{OK: true, Data: map[string]int32{"result": trafficBlockBadRequest}}
			}
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid request: %v", err)}
		}
		result := runFFICall(func() int32 { return ctl.applyTrafficBlock(request) })
		return pipeResponse{OK: true, Data: map[string]int32{"result": result}}
	case "prepare_hotspot":
		var payload struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(cmd.Payload, &payload); err != nil || payload.Token == "" {
			return pipeResponse{OK: false, Error: "prepare_hotspot needs a token"}
		}
		done, result := pollPrepareHotspot(payload.Token)
		return pipeResponse{OK: true, Data: map[string]any{"result": result, "done": done}}
	case "set_hotspot_sharing":
		var payload struct {
			Request string `json:"request"`
		}
		if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid payload: %v", err)}
		}
		var request hotspotSharingRequest
		if err := json.Unmarshal([]byte(payload.Request), &request); err != nil {
			return pipeResponse{OK: false, Error: fmt.Sprintf("invalid request: %v", err)}
		}
		result := runFFICall(func() int32 { return ctl.setHotspotSharing(request) })
		return pipeResponse{OK: true, Data: map[string]int32{"result": result}}
	default:
		return pipeResponse{OK: false, Error: fmt.Sprintf("unknown action: %s", cmd.Action)}
	}
}
