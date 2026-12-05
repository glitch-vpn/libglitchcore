//go:build windows && !service

package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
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

	conn, err := dialService(commandPipeValueName, 2*time.Second)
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

	_, err := dialService(commandPipeValueName, 2*time.Second)
	if !errors.Is(err, errServicePipesNotPublished) {
		t.Fatalf("dial failed with %v, want the not-published error", err)
	}
}

func TestServiceDialRefusesAPublishedNameOutsideTheServicePipes(t *testing.T) {
	publishTestPipeName(t, `\\elsewhere\pipe\glitch_vpn_core_cmd`)

	_, err := dialService(commandPipeValueName, 2*time.Second)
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
		if got := verifyServicePipeServer(conn); !errors.Is(got, want) {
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
	dial := func() (net.Conn, error) {
		dials++
		// A subscription is announced before the next dial; wait for it to land.
		want := []int{0, 0, 0, 1, 2}[dials-1]
		for deadline := time.Now().Add(2 * time.Second); count() < want && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		seen = append(seen, count())
		switch dials {
		case 2:
			return nil, errors.New("the service is not up")
		case 5:
			close(quit)
			return nil, errors.New("end of the test")
		}
		client, server := net.Pipe()
		go func() {
			_, _ = server.Read(make([]byte, 1))
			_ = server.Close()
		}()
		return client, nil
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		runServiceEventLoop(dial, time.Millisecond, quit, InvalidateOwnTraffic)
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

func TestServiceInvalidatesTheClientLeaseBroker(t *testing.T) {
	replaceController(t, &CoreController{})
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
		runServiceEventLoop(func() (net.Conn, error) {
			if next != nil {
				conn := next
				next = nil
				return conn, nil
			}
			close(quit)
			return nil, errors.New("fixture disconnected")
		}, time.Millisecond, quit, func() {
			broker.mu.Lock()
			defer broker.mu.Unlock()
			broker.invalidateLocked()
		})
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
