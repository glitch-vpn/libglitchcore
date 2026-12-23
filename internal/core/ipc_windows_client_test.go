//go:build windows && !service

package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// publishTestPipeName points the client at a key of the test's own under
// HKEY_CURRENT_USER holding pipeName, or holding nothing when it is empty.
func publishTestPipeName(t *testing.T, pipeName string) {
	t.Helper()
	// The same test key as service_registry_windows_test.go, which builds only
	// with the service tag.
	location := registryLocation{root: registry.CURRENT_USER, path: fmt.Sprintf(`Software\glitch_vpn_core_test_%d`, os.Getpid())}
	key, _, err := registry.CreateKey(location.root, location.path, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	if pipeName != "" {
		if err := key.SetStringValue(commandPipeValueName, pipeName); err != nil {
			t.Fatal(err)
		}
	}
	previousLocation := servicePipesLocation
	servicePipesLocation = location
	t.Cleanup(func() {
		servicePipesLocation = previousLocation
		registry.DeleteKey(location.root, location.path)
	})
}

func TestServiceDialRefusesAPipeAnOrdinaryAccountOwns(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("a pipe an elevated process creates belongs to the Administrators group")
	}
	name := fmt.Sprintf(`%sowner_test_%d`, servicePipePrefix, os.Getpid())
	listener, err := winio.ListenPipe(name, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if conn, err := listener.Accept(); err == nil {
			conn.Close()
		}
	}()
	publishTestPipeName(t, name)

	conn, _, err := dialService(commandPipeValueName, 2*time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("dialled a pipe the service does not own")
	}
	if !errors.Is(err, errNotTheServicePipe) {
		t.Fatalf("dial failed with %v, want an owner refusal", err)
	}
}

func TestServiceDialReportsAServiceThatPublishedNoPipes(t *testing.T) {
	publishTestPipeName(t, "")

	_, _, err := dialService(commandPipeValueName, 2*time.Second)
	if !errors.Is(err, errServicePipesNotPublished) {
		t.Fatalf("dial failed with %v, want the not-published error", err)
	}
}

func TestServiceDialRefusesAPublishedNameOutsideTheServicePipes(t *testing.T) {
	publishTestPipeName(t, `\\elsewhere\pipe\glitch_vpn_core_cmd`)

	_, _, err := dialService(commandPipeValueName, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "not a local pipe of its own") {
		t.Fatalf("dial failed with %v, want a refusal of the name", err)
	}
}

func TestServicePipeOwnerIsLocalSystemOrTheAdministrators(t *testing.T) {
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	administrators, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	user, err := windows.StringToSid("S-1-5-21-1111111111-2222222222-3333333333-1001")
	if err != nil {
		t.Fatal(err)
	}
	for owner, want := range map[*windows.SID]bool{system: true, administrators: true, user: false} {
		if got := ownedByTheService(owner); got != want {
			t.Errorf("a pipe owned by %s passes as the service's: %v, want %v", owner, got, want)
		}
	}
}

func TestServiceDialChecksThePipeIsServedByTheServiceProcess(t *testing.T) {
	name := fmt.Sprintf(`%sserver_test_%d`, servicePipePrefix, os.Getpid())
	listener, err := winio.ListenPipe(name, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	previousProcessID := lookUpServiceProcessID
	t.Cleanup(func() { lookUpServiceProcessID = previousProcessID })

	for serviceProcessID, want := range map[uint32]error{uint32(os.Getpid()): nil, uint32(os.Getpid()) + 4: errNotTheServicePipe} {
		lookUpServiceProcessID = func() (uint32, error) { return serviceProcessID, nil }
		conn, err := dialPipeAtIdentification(name, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if _, got := verifyServicePipeServer(conn); !errors.Is(got, want) {
			t.Errorf("with the service as process %d: %v, want %v", serviceProcessID, got, want)
		}
		conn.Close()
	}
}

// Reads the installed service's state, which needs no more than a standard
// account holds; skipped where no service is installed.
func TestServiceProcessIDIsReadableWithQueryStatusAccess(t *testing.T) {
	_, err := runningServiceProcessID()
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		t.Skip("no service installed")
	}
	if err != nil && !errors.Is(err, errServiceNotRunning) {
		t.Fatal(err)
	}
}

// A subscription to the service's events says ServiceReattached once when it
// follows an earlier one, and says nothing the first time or when a dial fails.
func TestServiceEventLoopSaysReattachedOncePerResubscription(t *testing.T) {
	replaceController(t, &CoreController{})
	forgetServiceProcess(t)

	var mu sync.Mutex
	var reattached []string
	setStatusSink(func(code int32, message string) {
		if code == ServiceReattached {
			mu.Lock()
			reattached = append(reattached, message)
			mu.Unlock()
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(reattached)
	}

	// Each dial answers with a service that takes the subscription and hangs up.
	quit := make(chan struct{})
	var seen []int
	dials := 0
	dial := func() (net.Conn, uint32, error) {
		dials++
		// A subscription is announced before the next dial; wait for it to land.
		want := []int{0, 0, 0, 1, 2}[dials-1]
		for deadline := time.Now().Add(2 * time.Second); count() < want && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		seen = append(seen, count())
		switch dials {
		case 2:
			return nil, 0, errors.New("the service is not up")
		case 5:
			close(quit)
			return nil, 0, errors.New("end of the test")
		}
		return answeringEventPipe(), 1, nil
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		runServiceEventLoop(dial, func() (uint32, error) { return 1, nil }, time.Millisecond, quit, InvalidateOwnTraffic, func() {})
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the loop did not end")
	}

	// Before dial 1 none; before dial 2 the first subscription had said nothing;
	// dial 2 failed; dial 3's subscription follows an earlier one and says it
	// once; so does dial 4's.
	if want := []int{0, 0, 0, 1, 2}; fmt.Sprint(seen) != fmt.Sprint(want) {
		t.Errorf("announcements before each dial = %v, want %v", seen, want)
	}
	if fmt.Sprint(reattached) != "[[service] Reattached [service] Reattached]" {
		t.Errorf("messages = %q", reattached)
	}
}

func forgetServiceProcess(t *testing.T) {
	serviceProcess.Store(0)
	t.Cleanup(func() { serviceProcess.Store(0) })
}

// answeringEventPipe is a service that answers the subscription and hangs up.
func answeringEventPipe() net.Conn {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		if _, err := server.Read(make([]byte, 1)); err == nil {
			_, _ = io.WriteString(server, ownTrafficInvalidationLine)
		}
	}()
	return client
}

const ownTrafficInvalidationLine = `{"type":"` + ownTrafficInvalidationType + `"}` + "\n"

func collectServiceCodes(t *testing.T) func() []int32 {
	replaceController(t, &CoreController{})
	forgetServiceProcess(t)
	var mu sync.Mutex
	var codes []int32
	setStatusSink(func(code int32, _ string) {
		if code == ServiceGone || code == ServiceReattached || code == EngineError {
			mu.Lock()
			codes = append(codes, code)
			mu.Unlock()
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	return func() []int32 {
		drained := make(chan struct{})
		deferredStatus.offer(statusEvent{callback: func(int32, string) { close(drained) }}, true)
		select {
		case <-drained:
		case <-time.After(5 * time.Second):
			t.Fatal("the IPC status queue did not drain")
		}
		mu.Lock()
		defer mu.Unlock()
		return append([]int32(nil), codes...)
	}
}

func TestServiceEventPipeKeepsTheFirstFrameFromAGreeingProcess(t *testing.T) {
	codes := collectServiceCodes(t)
	serviceProcess.Store(1)
	version := serviceProcessVersion.Load()
	answerServiceCommands(t, 2, `{"ok":true}`)
	if err := serviceEngineStart("xray", EngineStartRequest{}); err != nil {
		t.Fatal(err)
	}
	if !relayServiceEvents(answeringEventPipe(), 2, version, func() {}, func() {}) {
		t.Fatal("the pipe agreed with the process that took the start")
	}
	if got := codes(); fmt.Sprint(got) != fmt.Sprint([]int32{ServiceGone}) || serviceProcess.Load() != 2 {
		t.Fatalf("events = %v, process = %d", got, serviceProcess.Load())
	}
}

func TestServiceEventPipeDoesNotHoldTheProcessLockInTheStatusSink(t *testing.T) {
	collectServiceCodes(t)
	reentered := make(chan struct{})
	setStatusSink(func(code int32, _ string) {
		if code == EngineError {
			reportServiceProcessGone(func() (uint32, error) { return 1, nil })
			close(reentered)
		}
	})
	client, server := net.Pipe()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		defer server.Close()
		if _, err := server.Read(make([]byte, 1)); err == nil {
			_, _ = fmt.Fprintf(server, "{\"code\":%d}\n", EngineError)
		}
	}()
	relayServiceEvents(client, 1, serviceProcessVersion.Load(), func() {}, func() {})
	select {
	case <-reentered:
	case <-time.After(5 * time.Second):
		t.Fatal("the relayed event could not reenter service process tracking")
	}
}

func TestServiceEventLoopSaysGoneOncePerProcess(t *testing.T) {
	type look struct {
		processID uint32
		err       error
	}
	type round struct {
		pipe   bool
		silent bool
		look   look // what the service manager answers from this dial on
	}
	failed := errors.New("no pipe")
	for name, test := range map[string]struct {
		rounds []round
		want   []int32
	}{
		"gone for good":             {[]round{{pipe: true, look: look{0, errServiceNotRunning}}, {look: look{0, errServiceNotRunning}}, {look: look{0, errServiceNotRunning}}}, []int32{ServiceGone}},
		"uninstalled":               {[]round{{pipe: true, look: look{0, fmt.Errorf("open the service: %w", windows.ERROR_SERVICE_DOES_NOT_EXIST)}}, {}}, []int32{ServiceGone}},
		"replaced between dials":    {[]round{{pipe: true, look: look{1, nil}}, {pipe: true, look: look{2, nil}}}, []int32{ServiceGone, ServiceReattached}},
		"gone, then back":           {[]round{{pipe: true, look: look{0, errServiceNotRunning}}, {pipe: true, look: look{2, nil}}}, []int32{ServiceGone, ServiceReattached}},
		"a broken pipe":             {[]round{{pipe: true, look: look{1, nil}}, {look: look{1, nil}}, {pipe: true, look: look{1, nil}}}, []int32{ServiceReattached}},
		"an unreadable manager":     {[]round{{pipe: true, look: look{0, windows.ERROR_ACCESS_DENIED}}, {look: look{0, windows.ERROR_ACCESS_DENIED}}, {pipe: true, look: look{1, nil}}}, []int32{ServiceReattached}},
		"never subscribed":          {[]round{{look: look{0, errServiceNotRunning}}, {look: look{0, errServiceNotRunning}}}, nil},
		"a pipe that stayed silent": {[]round{{pipe: true, silent: true, look: look{0, errServiceNotRunning}}, {pipe: true, look: look{2, nil}}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			codes := collectServiceCodes(t)
			quit := make(chan struct{})
			dials := 0
			current := look{1, nil}
			served := uint32(1)
			dial := func() (net.Conn, uint32, error) {
				if dials == len(test.rounds) {
					close(quit)
					return nil, 0, failed
				}
				now := test.rounds[dials]
				dials++
				current = now.look
				if now.look.processID > 1 {
					served = now.look.processID
				}
				if !now.pipe {
					return nil, 0, fmt.Errorf("dial: %w", windows.ERROR_ACCESS_DENIED)
				}
				if now.silent {
					client, server := net.Pipe()
					go func() {
						_, _ = server.Read(make([]byte, 1))
						_ = server.Close()
					}()
					return client, served, nil
				}
				return answeringEventPipe(), served, nil
			}
			runServiceEventLoop(dial, func() (uint32, error) { return current.processID, current.err }, time.Millisecond, quit, func() {}, func() {})
			if got := codes(); fmt.Sprint(got) != fmt.Sprint(test.want) {
				t.Errorf("codes = %v, want %v", got, test.want)
			}
		})
	}
}

// The service goes while the loop waits between two dials, and the client says
// so without waiting for the next one.
func TestServiceGoneDuringThePause(t *testing.T) {
	codes := collectServiceCodes(t)
	quit := make(chan struct{})
	done := make(chan struct{})
	var ended atomic.Bool
	dials := 0
	dialed := make(chan struct{})
	go func() {
		defer close(done)
		runServiceEventLoop(func() (net.Conn, uint32, error) {
			if dials++; dials > 1 {
				return nil, 0, errors.New("dialed again")
			}
			defer close(dialed)
			return answeringEventPipe(), 1, nil
		}, func() (uint32, error) {
			if ended.Load() {
				return 0, errServiceNotRunning
			}
			return 1, nil
		}, time.Hour, quit, func() {}, func() {})
	}()
	<-dialed
	time.Sleep(50 * time.Millisecond)
	if got := codes(); len(got) != 0 {
		t.Fatalf("codes with the process alive = %v", got)
	}
	ended.Store(true)
	for deadline := time.Now().Add(500 * time.Millisecond); len(codes()) == 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	close(quit)
	<-done
	if got := codes(); fmt.Sprint(got) != fmt.Sprint([]int32{ServiceGone}) {
		t.Fatalf("codes = %v, want one %d within half a second", got, ServiceGone)
	}
	if dials != 1 {
		t.Fatalf("dials = %d, want 1", dials)
	}
}

// The subscription is quiet for longer than a service may take to answer it.
func TestServiceEventLoopDialsAtOnceAfterAHeldSubscription(t *testing.T) {
	const retryDelay = 300 * time.Millisecond
	collectServiceCodes(t)
	client, server := net.Pipe()
	quit := make(chan struct{})
	dials := 0
	var ended, redialed time.Time
	go func() {
		_, _ = server.Read(make([]byte, 1))
		_, _ = io.WriteString(server, ownTrafficInvalidationLine)
		time.Sleep(serviceSubscribeLimit + retryDelay)
		ended = time.Now()
		_ = server.Close()
	}()
	runServiceEventLoop(func() (net.Conn, uint32, error) {
		if dials++; dials == 1 {
			return client, 1, nil
		}
		redialed = time.Now()
		close(quit)
		return nil, 0, errors.New("end of the test")
	}, func() (uint32, error) { return 1, nil }, retryDelay, quit, func() {}, func() {})
	if waited := redialed.Sub(ended); waited < 0 || waited > retryDelay/2 {
		t.Fatalf("the next dial came %v after the pipe's end", waited)
	}
}

func TestASilentEventPipeIsGivenUp(t *testing.T) {
	for name, takesTheByte := range map[string]bool{"takes the subscription": true, "takes nothing": false} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			if takesTheByte {
				go func() { _, _ = server.Read(make([]byte, 1)) }()
			}
			done := make(chan bool, 1)
			go func() {
				done <- relayServiceEvents(client, 1, serviceProcessVersion.Load(), func() {}, func() { t.Error("subscribed to a silent pipe") })
			}()
			select {
			case answered := <-done:
				if answered {
					t.Fatal("a silent pipe counted as answered")
				}
			case <-time.After(serviceSubscribeLimit + 3*time.Second):
				t.Fatal("the client waits on a silent pipe")
			}
		})
	}
}

func TestServiceEventPipeCannotRetakeAStartedSession(t *testing.T) {
	for _, test := range []struct {
		name       string
		subscribed bool
		reusedPID  bool
	}{
		{name: "delayed first frame"},
		{name: "buffered after subscription", subscribed: true},
		{name: "same PID after another process", subscribed: true, reusedPID: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			codes := collectServiceCodes(t)
			serviceProcess.Store(1)
			version := serviceProcessVersion.Load()
			client, server := net.Pipe()
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(5 * time.Second))
			subscribed := make(chan struct{})
			done := make(chan bool, 1)
			invalidations := 0
			go func() {
				done <- relayServiceEvents(client, 1, version, func() { invalidations++ }, func() { close(subscribed) })
			}()
			if _, err := server.Read(make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			if test.subscribed {
				if _, err := io.WriteString(server, ownTrafficInvalidationLine); err != nil {
					t.Fatal(err)
				}
				select {
				case <-subscribed:
				case <-time.After(5 * time.Second):
					t.Fatal("the first process did not subscribe")
				}
			}
			start := func(process uint32) {
				t.Helper()
				answerServiceCommands(t, process, `{"ok":true}`)
				if err := serviceEngineStart("xray", EngineStartRequest{}); err != nil {
					t.Fatal(err)
				}
			}
			start(2)
			wantProcess, wantGone := uint32(2), []int32{ServiceGone}
			if test.reusedPID {
				start(1)
				wantProcess, wantGone = 1, append(wantGone, ServiceGone)
			}
			if _, err := io.WriteString(server, fmt.Sprintf("{\"code\":%d}\n%s", EngineError, ownTrafficInvalidationLine)); err != nil {
				t.Fatal(err)
			}
			select {
			case answered := <-done:
				if answered != test.subscribed {
					t.Errorf("answered = %v, want %v", answered, test.subscribed)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the overtaken pipe did not close")
			}
			wantInvalidations := 0
			if test.subscribed {
				wantInvalidations = 1
			}
			if got := codes(); fmt.Sprint(got) != fmt.Sprint(wantGone) || serviceProcess.Load() != wantProcess || invalidations != wantInvalidations {
				t.Fatalf("events = %v, process = %d, invalidations = %d", got, serviceProcess.Load(), invalidations)
			}
		})
	}
}

// answerServiceCommands stands in for the service's command pipe: each
// command is answered with reply, or the pipe is closed when reply is empty.
func answerServiceCommands(t *testing.T, processID uint32, reply string) {
	previous, previousIPC := dialServiceCommand, useServiceIPC
	useServiceIPC = true
	t.Cleanup(func() { dialServiceCommand, useServiceIPC = previous, previousIPC })
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = server.Read(make([]byte, 64*1024))
			_, _ = io.WriteString(server, reply)
		}()
		return client, processID, nil
	}
}

func TestAStartTheServiceDidNotAnswerHasItsOwnResult(t *testing.T) {
	codes := collectServiceCodes(t)
	start := func() int32 { return globalController.Load().engineStart("xray", EngineStartRequest{}) }

	answerServiceCommands(t, 1, "")
	if got := start(); got != glitchCoreResultServiceUnavailable {
		t.Errorf("with no answer the start returned %d", got)
	}
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) { return nil, 0, errServicePipesNotPublished }
	if got := start(); got != glitchCoreResultServiceUnavailable {
		t.Errorf("with no service the start returned %d", got)
	}
	if got := codes(); len(got) != 0 {
		t.Errorf("codes = %v, want none: the caller has the result", got)
	}

	answerServiceCommands(t, 1, `{"ok":false,"error":"engine start failed"}`)
	if got := start(); got != glitchCoreResultError {
		t.Errorf("a refused start returned %d", got)
	}
	if got := codes(); fmt.Sprint(got) != fmt.Sprint([]int32{EngineError}) {
		t.Errorf("codes = %v, want one %d", got, EngineError)
	}
}

func TestEngineStatusTellsNoAnswerFromNotRunning(t *testing.T) {
	collectServiceCodes(t)
	for reply, want := range map[string]int32{
		`{"ok":true,"data":{"running":true}}`:  glitchCoreResultSuccess,
		`{"ok":true,"data":{"running":false}}`: glitchCoreResultError,
		`{"ok":false,"error":"access denied"}`: glitchCoreResultServiceUnavailable,
		"":                                     glitchCoreResultServiceUnavailable,
	} {
		answerServiceCommands(t, 1, reply)
		if got := globalController.Load().engineIsRunning("xray"); got != want {
			t.Errorf("status answered %q reads %d, want %d", reply, got, want)
		}
	}
}

// A process that took a start and ended before the client subscribed to it is
// reported too, and no start is measured against a look-up older than itself.
func TestServiceGoneCoversTheProcessThatTookTheStart(t *testing.T) {
	codes := collectServiceCodes(t)
	answerServiceCommands(t, 7, `{"ok":true}`)
	start := func() {
		if got := globalController.Load().engineStart("xray", EngineStartRequest{}); got != glitchCoreResultSuccess {
			t.Fatalf("start = %d", got)
		}
	}
	start()
	reportServiceProcessGone(func() (uint32, error) { return 0, errServiceNotRunning })
	reportServiceProcessGone(func() (uint32, error) { return 0, errServiceNotRunning })
	if got := codes(); fmt.Sprint(got) != fmt.Sprint([]int32{ServiceGone}) {
		t.Fatalf("codes = %v, want one %d", got, ServiceGone)
	}

	serviceProcess.Store(6)
	reportServiceProcessGone(func() (uint32, error) {
		start() // in process 7, which says 6 is gone
		return 0, errServiceNotRunning
	})
	if got := codes(); fmt.Sprint(got) != fmt.Sprint([]int32{ServiceGone, ServiceGone}) || serviceProcess.Load() != 7 {
		t.Fatalf("codes = %v with process %d, want two %d and process 7", got, serviceProcess.Load(), ServiceGone)
	}
}

// A client that only asked what runs, at its start over a live session, hears
// of that process too.
func TestServiceGoneCoversTheProcessThatAnsweredRunning(t *testing.T) {
	codes := collectServiceCodes(t)
	for _, test := range []struct {
		reply string
		want  []int32
	}{
		{`{"ok":true,"data":{"running":false}}`, nil},
		{`{"ok":true,"data":{"running":true}}`, []int32{ServiceGone}},
	} {
		answerServiceCommands(t, 7, test.reply)
		globalController.Load().engineIsRunning("xray")
		reportServiceProcessGone(func() (uint32, error) { return 0, errServiceNotRunning })
		if got := codes(); fmt.Sprint(got) != fmt.Sprint(test.want) {
			t.Errorf("after %s: codes = %v, want %v", test.reply, got, test.want)
		}
	}

	// The answer of a process does not take the place of a newer one.
	serviceProcess.Store(8)
	globalController.Load().engineIsRunning("xray")
	if got := serviceProcess.Load(); got != 8 {
		t.Errorf("process = %d, want 8", got)
	}
}

func TestAStoppingServiceIsNotRunning(t *testing.T) {
	for state, want := range map[uint32]bool{
		windows.SERVICE_RUNNING:       true,
		windows.SERVICE_START_PENDING: true,
		windows.SERVICE_STOP_PENDING:  false,
		windows.SERVICE_STOPPED:       false,
	} {
		if got := serviceStateServes(state); got != want {
			t.Errorf("state %d serves = %v, want %v", state, got, want)
		}
	}
}

func TestServiceInvalidatesTheClientLeaseBroker(t *testing.T) {
	replaceController(t, &CoreController{})
	forgetServiceProcess(t)
	events := make(chan int32, 8)
	setStatusSink(func(code int32, _ string) { events <- code })
	t.Cleanup(func() { setStatusSink(nil) })

	broker := ownTrafficBroker{backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
		return owntraffic.Path{ID: "physical", Dial: (&net.Dialer{}).DialContext}, nil
	}}}
	policy := owntraffic.Policy{Version: 1, Revision: 1, Scope: "owner", Kind: owntraffic.PhysicalDirect}
	opened := broker.open(t.Context(), policy)
	if opened.Lease == nil {
		t.Fatalf("open = %+v", opened.Result)
	}
	defer linkrelay.Close(opened.Lease.ID)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(opened.Lease.Port))
	local, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	_ = local.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = local.Write([]byte{5, 1, 2})
	if _, err := io.ReadFull(local, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-events: // The client's policy install.
	case <-time.After(5 * time.Second):
		t.Fatal("missing local policy event")
	}

	client, service := net.Pipe()
	defer service.Close()
	_ = service.SetDeadline(time.Now().Add(5 * time.Second))
	quit := make(chan struct{})
	done := make(chan struct{})
	next := client
	go func() {
		defer close(done)
		runServiceEventLoop(func() (net.Conn, uint32, error) {
			if next != nil {
				conn := next
				next = nil
				return conn, 1, nil
			}
			close(quit)
			return nil, 0, errors.New("fixture disconnected")
		}, func() (uint32, error) { return 1, nil }, time.Millisecond, quit, func() {
			broker.mu.Lock()
			defer broker.mu.Unlock()
			broker.invalidateLocked()
		}, func() {})
	}()
	t.Cleanup(func() {
		service.Close()
		<-done
		broker.session.Close()
	})
	var subscription [1]byte
	if _, err := io.ReadFull(service, subscription[:]); err != nil || subscription[0] != ownTrafficEventSubscription {
		t.Fatalf("own traffic subscription = %v, %v", subscription, err)
	}
	// The service's own state must never replace the client's generation.
	for _, frame := range []string{
		`{"type":"status","code":304,"message":"remote generation"}`,
		`{"type":"own_traffic_invalidated"}`,
		`{"type":"status","code":501,"message":"fixture connected"}`,
	} {
		if _, err := io.WriteString(service, frame+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case code := <-events:
		if code != OwnTrafficEvent || broker.status().Generation != opened.Generation+1 {
			t.Fatalf("event = %d, client generation = %d", code, broker.status().Generation)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing client invalidation")
	}
	if _, err := local.Read(make([]byte, 1)); err == nil {
		t.Fatal("the first generation's lease survived")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("the first generation's lease stayed open")
	}
	reopened := broker.open(t.Context(), policy)
	if reopened.Lease == nil || reopened.Generation != opened.Generation+1 {
		t.Fatalf("reopened lease = %+v", reopened.Result)
	}
	defer linkrelay.Close(reopened.Lease.ID)
	service.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("event loop did not finish")
	}
	if state := broker.status(); state.Generation != reopened.Generation+1 {
		t.Fatalf("event pipe loss did not retire the second lease: %+v", state)
	}
}

func TestRegisterOwnTrafficBackendDoesNotStartServiceIPC(t *testing.T) {
	previousIPC, previousStart := useServiceIPC, ensureServiceIPC
	appTraffic.mu.Lock()
	previousBackend, previousSession := appTraffic.backend, appTraffic.session
	appTraffic.session = nil
	appTraffic.mu.Unlock()
	SetServiceIPC(true)
	starts := 0
	ensureServiceIPC = func() { starts++ }
	t.Cleanup(func() {
		SetServiceIPC(previousIPC)
		ensureServiceIPC = previousStart
		appTraffic.mu.Lock()
		appTraffic.backend, appTraffic.session = previousBackend, previousSession
		appTraffic.mu.Unlock()
	})
	RegisterOwnTrafficBackend(owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
		return owntraffic.Path{}, owntraffic.Offline
	}})
	if starts != 0 {
		t.Fatalf("backend registration started IPC %d times", starts)
	}
}

// Connections the service sent under an earlier recording reach the client
// late, in this one or in none.
func TestRelayedConnectionsAreOfTheRecordingAskedFor(t *testing.T) {
	replaceController(t, &CoreController{})
	previousDial, previousIPC, previousNumber := dialServiceCommand, useServiceIPC, serviceRecording.Load()
	useServiceIPC = true
	t.Cleanup(func() {
		connInspectEnabled.Store(false)
		dialServiceCommand, useServiceIPC = previousDial, previousIPC
		serviceRecording.Store(previousNumber)
	})
	answer := `{"ok":true}`
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_ = json.NewDecoder(server).Decode(new(struct{}))
			_, _ = io.WriteString(server, answer)
		}()
		return client, 1, nil
	}

	answer = `{"ok":true,"data":{"recording":7}}`
	applyConnInspector(true)
	for payload, want := range map[string]bool{
		`{"host":"a.test","recording":5}`: false,
		`{"host":"a.test","recording":7}`: true,
		`{"host":"a.test","recording":9}`: true, // the session changed since
	} {
		if passes := relayedConnRecording(payload) != 0; passes != want {
			t.Errorf("%s passes: %v, want %v", payload, passes, want)
		}
	}
	answer = `{"ok":true,"data":{"recording":0}}`
	applyConnInspector(false)
	if relayedConnRecording(`{"host":"a.test","recording":7}`) != 0 {
		t.Error("a connection passes with the inspector off")
	}
	// A service from before the numbers.
	answer = `{"ok":true}`
	applyConnInspector(true)
	if relayedConnRecording(`{"host":"a.test"}`) == 0 {
		t.Error("a connection without a number is refused")
	}
}
