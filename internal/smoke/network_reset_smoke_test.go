//go:build integration && !no_xray

package smoke

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

type freezeRelayConn struct {
	frozen atomic.Bool
	// passes is how many reads of either side go on to the other, 0 for all.
	passes, passed atomic.Int64
	done           chan struct{}
}

type freezeRelayWriter struct {
	io.Writer
	conn *freezeRelayConn
}

func (w freezeRelayWriter) Write(p []byte) (int, error) {
	passed, passes := w.conn.passed.Add(1), w.conn.passes.Load()
	if w.conn.frozen.Load() || passes > 0 && passed > passes {
		return len(p), nil
	}
	return w.Writer.Write(p)
}

func startFreezeRelay(t *testing.T, serverPort int) (string, <-chan *freezeRelayConn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan *freezeRelayConn, 16)
	var relay sync.WaitGroup
	relay.Go(func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			relay.Go(func() {
				defer client.Close()
				server, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", serverPort))
				if err != nil {
					return
				}
				defer server.Close()
				stop := context.AfterFunc(t.Context(), func() { client.Close(); server.Close() })
				defer stop()
				pair := &freezeRelayConn{done: make(chan struct{})}
				defer close(pair.done)
				select {
				case accepted <- pair:
				case <-t.Context().Done():
					return
				}
				copied := make(chan struct{})
				go func() {
					defer close(copied)
					_, _ = io.Copy(freezeRelayWriter{client, pair}, server)
					client.Close()
				}()
				_, _ = io.Copy(freezeRelayWriter{server, pair}, client)
				server.Close()
				<-copied
			})
		}
	})
	t.Cleanup(func() { listener.Close(); relay.Wait() })
	return listener.Addr().String(), accepted
}

func grpcResetLink(t *testing.T) (string, <-chan *freezeRelayConn) {
	t.Helper()
	settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
	upstream := startXrayManagedInbound(t, "vless", settings, `{"network":"grpc","grpcSettings":{"serviceName":"reset"}}`)
	addr, accepted := startFreezeRelay(t, upstream)
	return fmt.Sprintf("vless://%s@%s?security=none&type=grpc&serviceName=reset#Reset", testUUID, addr), accepted
}

func TestSmoke_XrayResetRestoresGRPC(t *testing.T) {
	checkGRPCSessionReset(t, "xray")
}

func checkGRPCSessionReset(t *testing.T, engine string) {
	t.Helper()
	core.Initialize()
	events := captureEvents(t)
	link, accepted := grpcResetLink(t)
	probe, probed := probeSite(t)
	port := startEngineInProxyMode(t, engine, link, map[string]string{
		"probeUrl": probe.URL, "resolveExternalIp": "0", "disableIPv6": "1",
	}, nil)
	events.waitFor(t, core.EngineConnected, 30*time.Second)
	assertGRPCSocketRecovery(t, socksDialer(t, port).DialContext, accepted, probed, core.EngineResetConnections, 4)
	if len(events.all(core.EngineConnected)) != 1 || len(events.all(core.EngineDisconnecting)) != 0 {
		t.Fatal("the session restarted during its socket resets")
	}
}

// probeSite is where the session's link check goes. The channel holds a signal
// once a check has come through the server.
func probeSite(t *testing.T) (*httptest.Server, chan struct{}) {
	t.Helper()
	probed := make(chan struct{}, 1)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case probed <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(site.Close)
	return site, probed
}

func assertGRPCSocketRecovery(t *testing.T, dial func(context.Context, string, string) (net.Conn, error), accepted <-chan *freezeRelayConn, probed <-chan struct{}, reset func(), cycles int) {
	t.Helper()
	const response = "through the server"
	echo := echoBody(t, response)
	client := &http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}
	fetch := func(timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, echo.URL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err == nil && string(body) != response {
			return fmt.Errorf("echo body = %q, want %q", body, response)
		}
		return err
	}
	// The link is checked at the start and after every reset. Two streams that
	// begin together with no connection open can open one each in mihomo, and the
	// spare one would pass for a redial.
	awaitProbe := func() {
		t.Helper()
		select {
		case <-probed:
		case <-time.After(10 * time.Second):
			t.Fatal("the link was not checked through the server")
		}
	}
	awaitProbe()
	if err := fetch(10 * time.Second); err != nil {
		t.Fatalf("before freeze: %v", err)
	}
	var old *freezeRelayConn
	select {
	case old = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("initial traffic did not reach the relay")
	}
	var beforeGoroutines, beforeSockets int
	if cycles > 1 {
		beforeGoroutines, beforeSockets = settledResources()
	}
	for range cycles {
		rx, tx, running := core.EngineTraffic()
		if !running {
			t.Fatal("engine stopped before the reset")
		}
		old.frozen.Store(true)
		if err := fetch(350 * time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("frozen transport should block until the request times out, got %v", err)
		}
		select {
		case <-accepted:
			t.Fatal("engine redialed before its socket was reset")
		case <-old.done:
			t.Fatal("relay closed the frozen connection before the reset")
		default:
		}
		select {
		case <-probed:
		default:
		}
		reset()
		select {
		case <-old.done:
		case <-time.After(5 * time.Second):
			t.Fatal("frozen connection survived the reset")
		}
		awaitProbe()
		deadline := time.Now().Add(5 * time.Second)
		for {
			err := fetch(time.Second)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("after reset: %v", err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		select {
		case old = <-accepted:
		default:
			t.Fatal("traffic resumed without a new server connection")
		}
		if afterRx, afterTx, running := core.EngineTraffic(); !running || afterRx < rx || afterTx < tx {
			t.Fatalf("reset regressed the session counters: (%d, %d) -> (%d, %d)", rx, tx, afterRx, afterTx)
		}
	}
	if cycles > 1 {
		afterGoroutines, afterSockets := settledResources()
		const noise = 2
		if afterGoroutines-beforeGoroutines > noise || afterSockets-beforeSockets > noise {
			t.Fatalf("after %d resets, goroutines %d -> %d, sockets %d -> %d", cycles, beforeGoroutines, afterGoroutines, beforeSockets, afterSockets)
		}
	}
}
