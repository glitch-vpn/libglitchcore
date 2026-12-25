//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	xrayOutbound "github.com/xtls/xray-core/app/proxyman/outbound"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	grpcLinkFormat  = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:%d?security=none&type=grpc&serviceName=svc"
	xhttpLinkFormat = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:%d?security=none&type=xhttp&path=/x"
)

// holdListener accepts connections and keeps them open, as a server that
// never answers does.
func holdListener(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			held = append(held, conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		for _, conn := range held {
			_ = conn.Close()
		}
	})
	return ln.Addr().(*net.TCPAddr).Port
}

// startedInstance starts a probe instance toward a server that holds its
// connections.
func startedInstance(t *testing.T, linkFormat string) (*xrayCore.Instance, *internet.MemoryStreamConfig) {
	t.Helper()
	link := fmt.Sprintf(linkFormat, holdListener(t))
	res, err := xrayconfig.BuildProbeConfig(t.Context(), link)
	if err != nil {
		t.Fatal(err)
	}
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, "")
	if err != nil {
		t.Fatal(err)
	}
	instance.StripLogApp(built)
	inst, err := NewProbe(built, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, open := probeSockets.Load(inst); open {
			_ = Close(inst)
		}
	})
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	streams := streamSettings(inst)
	if len(streams) != 1 {
		t.Fatalf("instance has %d stream settings", len(streams))
	}
	return inst, streams[0]
}

// dialInBackground keeps the dispatch available until the test closes the
// probe. Close its sockets first to unblock transport setup and then join it.
func dialInBackground(t *testing.T, inst *xrayCore.Instance) func() error {
	t.Helper()
	stop := startTestDispatch(t, t.Context(), inst, "tcp:127.0.0.1:9", "")
	closeAndWait := func() error {
		var err error
		if _, open := probeSockets.Load(inst); open {
			err = Close(inst)
		}
		stop()
		return err
	}
	t.Cleanup(func() { _ = closeAndWait() })
	return closeAndWait
}

func hasGRPCClient(stream *internet.MemoryStreamConfig) *connectivity.State {
	globalDialerAccess.Lock()
	defer globalDialerAccess.Unlock()
	for key, conn := range globalDialerMap {
		if key.MemoryStreamConfig == stream && conn != nil && !sweep.standIn.is(conn) {
			state := conn.GetState()
			return &state
		}
	}
	return nil
}

func hasXHTTPClient(stream *internet.MemoryStreamConfig) bool {
	xhttpDialerAccess.Lock()
	defer xhttpDialerAccess.Unlock()
	for key := range xhttpDialerMap {
		if key.MemoryStreamConfig == stream {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, what string, within time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %v", what, within)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A dial has to show up in the linked maps. A renamed xray symbol still
// links and leaves a map empty, so vet and the build do not catch it.
func TestLinkedMapsSeeDials(t *testing.T) {
	// Instance construction rewrites Xray's global system dialer state.
	grpcInst, grpcStream := startedInstance(t, grpcLinkFormat)
	xhttpInst, xhttpStream := startedInstance(t, xhttpLinkFormat)
	dialInBackground(t, grpcInst)
	dialInBackground(t, xhttpInst)
	waitFor(t, "a gRPC client in the linked map", 3*time.Second, func() bool { return hasGRPCClient(grpcStream) != nil })
	waitFor(t, "an XHTTP client in the linked map", 3*time.Second, func() bool { return hasXHTTPClient(xhttpStream) })
}

// A dial delayed until after the instance closed, and past the sweep's
// attention, builds a client that is refused and then closed, not one that
// redials for ever.
func TestLateClientOfAClosedInstanceIsClosed(t *testing.T) {
	inst, stream := startedInstance(t, grpcLinkFormat)
	globalDialerAccess.Lock()
	dialInBackground(t, inst)
	time.Sleep(200 * time.Millisecond)
	// Close without handing the stream settings to the sweep.
	sockets, _ := probeSockets.LoadAndDelete(inst)
	sockets.(*InstanceSockets).Close()
	err := inst.Close()
	globalDialerAccess.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the late client to reach the map", 3*time.Second, func() bool { return hasGRPCClient(stream) != nil })
	waitFor(t, "the late client to be closed", 4*time.Second, func() bool { return hasGRPCClient(stream) == nil })
	time.Sleep(2 * time.Second)
	if state := hasGRPCClient(stream); state != nil {
		t.Fatalf("a client is back in the map: %v", *state)
	}
}

// A managed own-traffic tag that was released refuses a late dial the same
// way, and the client the dial belongs to is closed.
func TestLateClientOfAReleasedManagedTagIsClosed(t *testing.T) {
	t.Parallel()
	tag, release := registerManagedSocket(nil, socketPolicy{})
	release()
	stream := &internet.MemoryStreamConfig{SocketSettings: &internet.SocketConfig{Interface: tag}}
	conn, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	globalDialerAccess.Lock()
	if globalDialerMap == nil {
		globalDialerMap = make(map[dialerConf]*grpc.ClientConn)
	}
	key := dialerConf{MemoryStreamConfig: stream}
	globalDialerMap[key] = conn
	globalDialerAccess.Unlock()
	t.Cleanup(func() {
		globalDialerAccess.Lock()
		delete(globalDialerMap, key)
		globalDialerAccess.Unlock()
	})

	dest, err := xrayNet.ParseDestination("tcp:127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, stream.SocketSettings); !errors.Is(err, owntraffic.Stale) {
		t.Fatalf("dial under a released tag = %v, want owntraffic.Stale", err)
	}
	waitFor(t, "the late client to be closed", 4*time.Second, func() bool { return conn.GetState() == connectivity.Shutdown })
}

// The sweep edits xray's maps under the mutexes xray itself holds. A renamed
// mutex still links, to a private one that guards nothing, so the test holds
// each linked mutex and checks that xray's dial waits for it.
func TestLinkedMutexesGuardXraysMaps(t *testing.T) {
	cases := []struct {
		name   string
		format string
		mutex  *sync.Mutex
		has    func(*internet.MemoryStreamConfig) bool
	}{
		{"grpc", grpcLinkFormat, &globalDialerAccess, func(stream *internet.MemoryStreamConfig) bool {
			for key := range globalDialerMap {
				if key.MemoryStreamConfig == stream {
					return true
				}
			}
			return false
		}},
		{"xhttp", xhttpLinkFormat, &xhttpDialerAccess, func(stream *internet.MemoryStreamConfig) bool {
			for key := range xhttpDialerMap {
				if key.MemoryStreamConfig == stream {
					return true
				}
			}
			return false
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			inst, stream := startedInstance(t, c.format)
			c.mutex.Lock()
			dialInBackground(t, inst)
			time.Sleep(300 * time.Millisecond)
			during := c.has(stream)
			c.mutex.Unlock()
			if during {
				t.Fatal("xray changed its map while the linked mutex was held")
			}
			waitFor(t, "xray's dial to continue once the mutex is released", 3*time.Second, func() bool {
				c.mutex.Lock()
				defer c.mutex.Unlock()
				return c.has(stream)
			})
		})
	}
}

// The sweep takes the clients of a closed instance and leaves another
// instance's alone.
func TestSweepTakesAClosedInstancesClientsOnly(t *testing.T) {
	for _, linkFormat := range []string{grpcLinkFormat, xhttpLinkFormat} {
		live, liveStream := startedInstance(t, linkFormat)
		closed, closedStream := startedInstance(t, linkFormat)
		closeLive := dialInBackground(t, live)
		closeClosed := dialInBackground(t, closed)
		has := func(stream *internet.MemoryStreamConfig) bool {
			return hasGRPCClient(stream) != nil || hasXHTTPClient(stream)
		}
		waitFor(t, "both instances to open a client", 3*time.Second, func() bool { return has(liveStream) && has(closedStream) })
		if err := closeClosed(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the closed instance's client to be taken", 2*sweepTick+time.Second, func() bool { return !has(closedStream) })
		if state := hasGRPCClient(liveStream); linkFormat == grpcLinkFormat && (state == nil || *state == connectivity.Shutdown) {
			t.Fatalf("the live instance's gRPC client is gone or shut down: %v", state)
		}
		if linkFormat == xhttpLinkFormat && !hasXHTTPClient(liveStream) {
			t.Fatal("the live instance's XHTTP client is gone")
		}
		if err := closeLive(); err != nil {
			t.Fatal(err)
		}
	}
}

// A pointer stays until it has had no client for the whole quiet period, so
// a client xray's retry loop opens late is still taken. Until then the map
// holds a stand-in under its key, which xray's own retries reuse.
func TestPointerLeavesTheSweepAfterAQuietPeriod(t *testing.T) {
	stream := &internet.MemoryStreamConfig{}
	key := dialerConf{MemoryStreamConfig: stream}
	sweeper := &clientSweep{
		lastSeen: map[*internet.MemoryStreamConfig]time.Time{stream: time.Now().Add(-quietPeriod - time.Second)},
		running:  true,
	}
	entry := func() *grpc.ClientConn {
		globalDialerAccess.Lock()
		defer globalDialerAccess.Unlock()
		return globalDialerMap[key]
	}

	conn, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	globalDialerAccess.Lock()
	if globalDialerMap == nil {
		globalDialerMap = make(map[dialerConf]*grpc.ClientConn)
	}
	globalDialerMap[key] = conn
	globalDialerAccess.Unlock()

	if !sweeper.sweepOnce() {
		t.Fatal("a pointer with a client left the sweep")
	}
	if state := conn.GetState(); state != connectivity.Shutdown {
		t.Fatalf("the client is %v, want it closed", state)
	}
	if got := entry(); !sweeper.standIn.is(got) || got.GetState() == connectivity.Shutdown {
		t.Fatalf("the map holds %v after the sweep, want the live stand-in", got)
	}
	if !sweeper.sweepOnce() {
		t.Fatal("a pointer left the sweep right after its last client")
	}
	sweeper.lastSeen[stream] = time.Now().Add(-quietPeriod)
	if sweeper.sweepOnce() {
		t.Fatal("a pointer stayed in the sweep after a quiet period")
	}
	if entry() != nil {
		t.Fatal("the stand-in stayed in the map after the pointer left the sweep")
	}
}

// A dial through the stand-in fails at once and opens nothing.
func TestClosedClientRefusesAStream(t *testing.T) {
	t.Parallel()
	var stand closedClient
	defer stand.release()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err := stand.get().NewStream(ctx, &grpc.StreamDesc{StreamName: "Tun", ClientStreams: true, ServerStreams: true}, "/svc/Tun")
	if err == nil || !strings.Contains(err.Error(), errClientClosed.Error()) {
		t.Fatalf("stream = %v, want the closed-instance error", err)
	}
}

// A handler that wraps another, as the managed mux's does, still gives up the
// wrapped handler's stream settings.
func TestStreamSettingsReachWrappedHandlers(t *testing.T) {
	inst, stream := startedInstance(t, grpcLinkFormat)
	manager := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	handlers := manager.ListHandlers(context.Background())
	if len(handlers) != 1 {
		t.Fatalf("%d handlers", len(handlers))
	}
	type wrapper struct {
		*xrayOutbound.Handler
		plain *xrayOutbound.Handler
	}
	plain := handlers[0].(*xrayOutbound.Handler)
	var found []*internet.MemoryStreamConfig
	collectHandler(&wrapper{plain: plain}, map[outbound.Handler]struct{}{}, map[*internet.MemoryStreamConfig]struct{}{}, &found)
	if len(found) != 1 || found[0] != stream {
		t.Fatalf("found %v, want the wrapped handler's settings %p", found, stream)
	}
}
