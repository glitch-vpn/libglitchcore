//go:build !no_xray

package xraydialer

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	xrayOutbound "github.com/xtls/xray-core/app/proxyman/outbound"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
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
	go func() {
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
	})
	return ln.Addr().(*net.TCPAddr).Port
}

// dialingInstance starts a probe instance and dials through it, so the
// transport it uses opens a client.
func dialingInstance(t *testing.T, linkFormat string) (*xrayCore.Instance, *internet.MemoryStreamConfig) {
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
	inst, err := NewProbe(built)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	streams := streamSettings(inst)
	if len(streams) != 1 {
		t.Fatalf("instance has %d stream settings", len(streams))
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if conn, _ := DialTCP(ctx, inst, "", "127.0.0.1:9"); conn != nil {
			_ = conn.Close()
		}
	}()
	return inst, streams[0]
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
	t.Parallel()
	grpcInst, grpcStream := dialingInstance(t, grpcLinkFormat)
	defer Close(grpcInst)
	xhttpInst, xhttpStream := dialingInstance(t, xhttpLinkFormat)
	defer Close(xhttpInst)
	waitFor(t, "a gRPC client in the linked map", 3*time.Second, func() bool { return hasGRPCClient(grpcStream) != nil })
	waitFor(t, "an XHTTP client in the linked map", 3*time.Second, func() bool { return hasXHTTPClient(xhttpStream) })
}

// The sweep takes the clients of a closed instance and leaves another
// instance's alone.
func TestSweepTakesAClosedInstancesClientsOnly(t *testing.T) {
	t.Parallel()
	for _, linkFormat := range []string{grpcLinkFormat, xhttpLinkFormat} {
		live, liveStream := dialingInstance(t, linkFormat)
		closed, closedStream := dialingInstance(t, linkFormat)
		has := func(stream *internet.MemoryStreamConfig) bool {
			return hasGRPCClient(stream) != nil || hasXHTTPClient(stream)
		}
		waitFor(t, "both instances to open a client", 3*time.Second, func() bool { return has(liveStream) && has(closedStream) })
		if err := Close(closed); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the closed instance's client to be taken", 2*sweepTick+time.Second, func() bool { return !has(closedStream) })
		if state := hasGRPCClient(liveStream); linkFormat == grpcLinkFormat && (state == nil || *state == connectivity.Shutdown) {
			t.Fatalf("the live instance's gRPC client is gone or shut down: %v", state)
		}
		if linkFormat == xhttpLinkFormat && !hasXHTTPClient(liveStream) {
			t.Fatal("the live instance's XHTTP client is gone")
		}
		_ = Close(live)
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
	held := map[*internet.MemoryStreamConfig][]*splithttp.XmuxClient{}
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

	if !sweeper.sweepOnce(held) {
		t.Fatal("a pointer with a client left the sweep")
	}
	if state := conn.GetState(); state != connectivity.Shutdown {
		t.Fatalf("the client is %v, want it closed", state)
	}
	if got := entry(); !sweeper.standIn.is(got) || got.GetState() == connectivity.Shutdown {
		t.Fatalf("the map holds %v after the sweep, want the live stand-in", got)
	}
	if !sweeper.sweepOnce(held) {
		t.Fatal("a pointer left the sweep right after its last client")
	}
	sweeper.lastSeen[stream] = time.Now().Add(-quietPeriod)
	if sweeper.sweepOnce(held) {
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
	t.Parallel()
	inst, stream := dialingInstance(t, grpcLinkFormat)
	defer Close(inst)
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
