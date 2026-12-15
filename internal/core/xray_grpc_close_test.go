//go:build !no_xray

package core

import (
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

// A session over gRPC keeps dialing a server that accepts and drops. Disconnect
// ends that.
func TestSessionStopsDialingAGRPCServer(t *testing.T) {
	session, port := acceptAndDrop(t)
	before := grpcClientGoroutines()
	x := startGRPCSession(t, port)
	waitForDials(t, session, "session")
	if grpcClientGoroutines() == before {
		t.Fatal("the session never opened a gRPC client")
	}
	if x.HandleXrayStop() != glitchCoreResultSuccess {
		t.Fatal("stop failed")
	}
	// Stop returns before the instance is down, and a vless dial still in
	// retry can open one more client over the next few seconds. The socket
	// marker is gone by then, so a leftover client never reaches TCP: it shows
	// up as a gRPC goroutine.
	deadline := time.Now().Add(8 * time.Second)
	for x.HandleXrayIsRunning() == glitchCoreResultSuccess && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if x.HandleXrayIsRunning() == glitchCoreResultSuccess {
		t.Fatal("session did not stop")
	}
	deadline = time.Now().Add(12 * time.Second)
	for grpcClientGoroutines() > before && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if extra := dialsDuring(session, 0, 2*time.Second); extra != 0 {
		t.Fatalf("dialed %d more times after disconnect", extra)
	}
	if n := grpcClientGoroutines() - before; n > 0 {
		t.Fatalf("%d gRPC client goroutines still running after disconnect", n)
	}
}

func grpcClientGoroutines() int {
	buf := make([]byte, 2<<20)
	n := runtime.Stack(buf, true)
	count := 0
	for _, g := range strings.Split(string(buf[:n]), "\n\n") {
		if strings.Contains(g, "google.golang.org/grpc.(*addrConn)") {
			count++
		}
	}
	return count
}

// A probe of another server, and the sweep that closes its clients, leave a
// live session's client open: the session's server is still dialed after the
// probe's is not.
func TestProbeLeavesALiveGRPCSessionDialing(t *testing.T) {
	session, sessionPort := acceptAndDrop(t)
	probe, probePort := acceptAndDrop(t)
	startGRPCSession(t, sessionPort)
	waitForDials(t, session, "session")

	link := fmt.Sprintf("vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:%d?security=none&type=grpc&serviceName=svc", probePort)
	results := pinger.Measure(pinger.Request{
		Engine:    "xray",
		Links:     []string{link},
		ProbeURL:  "http://127.0.0.1:1/",
		TimeoutMs: 1000,
	})
	if len(results) != 1 || results[0].Engine != "xray" {
		t.Fatalf("probe = %+v", results)
	}
	waitForDials(t, probe, "probe")

	// The probe's clients are closed within two sweep ticks and a retry
	// loop's length; after that the session's client is the only one dialing.
	if extra := dialsDuring(probe, 4*time.Second, 2*time.Second); extra != 0 {
		t.Fatalf("the probe's server was dialed %d more times", extra)
	}
	base := session.Load()
	deadline := time.Now().Add(20 * time.Second)
	for session.Load() == base && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if session.Load() == base {
		t.Fatal("the session's client stopped dialing its server after the probe's sweep")
	}
}

func startGRPCSession(t *testing.T, port int) *CoreController {
	t.Helper()
	x := newXraySessionController(t)
	proxyPort, _ := loopbackProxyPort(t)
	link := fmt.Sprintf("vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:%d?security=none&type=grpc&serviceName=svc", port)
	if res := x.HandleXrayStart(EngineStartRequest{
		Config: link,
		Opts: map[string]string{
			"proxyPort":                proxyPort,
			"resolveExternalIp":        "0",
			"livenessProbeTimeoutSec":  "2",
			"livenessQuickIntervalSec": "30",
			"livenessSilenceSec":       "30",
			"livenessIntervalSec":      "300",
		},
	}); res != glitchCoreResultSuccess {
		t.Fatalf("start = %d", res)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if x.HandleXrayIsRunning() == glitchCoreResultSuccess {
			return x
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("session did not come up")
	return nil
}

func waitForDials(t *testing.T, dials *atomic.Int32, which string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for dials.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if dials.Load() == 0 {
		t.Fatalf("the %s never dialed", which)
	}
}

func acceptAndDrop(t *testing.T) (*atomic.Int32, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var dials atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = conn.Close()
		}
	}()
	return &dials, ln.Addr().(*net.TCPAddr).Port
}

func dialsDuring(dials *atomic.Int32, settle, window time.Duration) int32 {
	time.Sleep(settle)
	base := dials.Load()
	time.Sleep(window)
	return dials.Load() - base
}
