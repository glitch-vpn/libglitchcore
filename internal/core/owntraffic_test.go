package core

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"golang.org/x/net/proxy"
)

func TestOwnTrafficCommandIsStrictAndLeavesLegacyRequestsAlone(t *testing.T) {
	if _, handled := OwnTrafficCommand([]byte(`{"link":"fixture"}`)); handled {
		t.Fatal("legacy request was intercepted")
	}
	for _, raw := range []string{
		`{"mode":"ownTraffic","version":2,"command":"status"}`,
		`{"mode":"ownTraffic","version":1,"command":"ping"}`,
		`{"mode":"ownTraffic","version":1,"command":"status","link":"fixture"}`,
		`{"mode":"ownTraffic","mode":"diagnostics","version":1,"command":"status","link":"fixture"}`,
	} {
		wire, handled := OwnTrafficCommand([]byte(raw))
		var reply ownTrafficReply
		if !handled || json.Unmarshal([]byte(wire), &reply) != nil || reply.Reason != owntraffic.InvalidPolicy {
			t.Fatalf("invalid managed request = %s, %v", wire, handled)
		}
	}
}

func TestOwnTrafficBrokerDistinguishesOfflinePathAndOrigin(t *testing.T) {
	broker := ownTrafficBroker{}
	policy := owntraffic.Policy{Version: 1, Revision: 1, Kind: owntraffic.PhysicalDirect, Scope: "owner"}
	for _, test := range []struct {
		cause owntraffic.Failure
		phase owntraffic.Phase
	}{
		{owntraffic.Offline, owntraffic.NoNetwork},
		{owntraffic.Unavailable, owntraffic.Waiting},
	} {
		broker.backend.Physical = func(context.Context) (owntraffic.Path, error) { return owntraffic.Path{}, test.cause }
		reply := broker.open(t.Context(), policy)
		if reply.Lease != nil || reply.Phase != test.phase || reply.Reason != test.cause {
			t.Fatalf("open = %+v", reply)
		}
	}
	old := broker.session
	oldState := broker.status()
	broker.invalidateLocked()
	broker.report(old, policy.Scope, owntraffic.Unavailable)
	if state := broker.status(); state.Generation <= oldState.Generation || state.Reason != "" {
		t.Fatalf("retired generation overwrote new state: %+v", state)
	}
	broker.backend.Physical = func(context.Context) (owntraffic.Path, error) {
		return owntraffic.Path{ID: "test-underlay", Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, owntraffic.Destination
		}}, nil
	}
	reply := broker.open(t.Context(), policy)
	if reply.Lease == nil || reply.Phase != owntraffic.Waiting || reply.Reason != "" {
		t.Fatalf("opening a listener implied a ready path: %+v", reply.Result)
	}
	defer broker.session.Close()
	defer linkrelay.Close(reply.Lease.ID)
	policy.LocalHost = "127.0.0.1"
	if got := broker.open(t.Context(), policy); got.Lease != nil || got.Reason != owntraffic.Stale {
		t.Fatalf("same-revision authority change = %+v", got)
	}
	policy.LocalHost = ""
	policy.Revision++
	policy.Kind, policy.Reason = owntraffic.UnavailableWay, owntraffic.MissingSelection
	if got := broker.open(t.Context(), policy); got.Lease != nil || got.Reason != owntraffic.MissingSelection {
		t.Fatalf("missing selection = %+v", got)
	}
	policy.Revision--
	policy.Kind, policy.Reason = owntraffic.PhysicalDirect, ""
	if got := broker.open(t.Context(), policy); got.Lease != nil || got.Reason != owntraffic.Stale {
		t.Fatalf("obsolete policy = %+v", got)
	}
}

func TestOwnTrafficInstallPublishesUnavailableSelection(t *testing.T) {
	previous := globalController.Swap(&CoreController{})
	defer globalController.Store(previous)
	previousSink, _ := statusSink.Load().(func(int32, string))
	defer setStatusSink(previousSink)
	events := make(chan owntraffic.Result, 4)
	setStatusSink(func(code int32, message string) {
		if code == OwnTrafficEvent {
			var result owntraffic.Result
			if json.Unmarshal([]byte(message), &result) == nil {
				events <- result
			}
		}
	})
	broker := ownTrafficBroker{}
	for i, reason := range []owntraffic.Failure{owntraffic.MissingSelection, owntraffic.Offline} {
		policy := owntraffic.Policy{Version: 1, Revision: uint64(i + 1), Kind: owntraffic.UnavailableWay, Scope: "owner", Reason: reason}
		wire, _ := json.Marshal(ownTrafficRequest{Mode: "ownTraffic", Version: 1, Command: "install", Policy: &policy})
		reply := broker.command(wire)
		if reply.Reason != reason || reply.Result != broker.status() ||
			(reason == owntraffic.Offline) != (reply.Phase == owntraffic.NoNetwork) {
			t.Fatalf("install %s = %+v", reason, reply.Result)
		}
		select {
		case got := <-events:
			if got != reply.Result {
				t.Fatalf("install %s emitted %+v", reason, got)
			}
		case <-time.After(time.Second):
			t.Fatalf("install %s did not emit a status event", reason)
		}
	}
	defer broker.session.Close()
}

func TestOwnTrafficOpenDeadlinePublishesPathUnavailable(t *testing.T) {
	broker := ownTrafficBroker{backend: owntraffic.Backend{Physical: func(ctx context.Context) (owntraffic.Path, error) {
		<-ctx.Done()
		return owntraffic.Path{}, ctx.Err()
	}}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	policy := owntraffic.Policy{Version: 1, Revision: 1, Scope: "owner", Kind: owntraffic.PhysicalDirect}
	reply := broker.open(ctx, policy)
	defer broker.session.Close()
	if reply.Lease != nil || reply.Reason != owntraffic.Unavailable || reply.Result != broker.status() {
		t.Fatalf("unanswered open = %+v, status = %+v", reply.Result, broker.status())
	}
}

type ownTrafficStartEngine struct{}

func (ownTrafficStartEngine) ID() string { return "own-traffic-fixture" }
func (ownTrafficStartEngine) Start(*CoreController, EngineStartRequest) int32 {
	return glitchCoreResultSuccess
}
func (ownTrafficStartEngine) Stop(*CoreController) int32                     { return glitchCoreResultError }
func (ownTrafficStartEngine) IsRunning(*CoreController) int32                { return glitchCoreResultError }
func (ownTrafficStartEngine) Traffic(*CoreController) (uint64, uint64, bool) { return 0, 0, false }

func TestOwnTrafficStaleSeedDoesNotBlockEngineStart(t *testing.T) {
	engine := ownTrafficStartEngine{}
	registerEngine(engine)
	defer delete(engineRegistry, engine.ID())
	appTraffic.mu.Lock()
	policy, session, state := appTraffic.policy, appTraffic.session, appTraffic.state
	owner, scopes, paths := appTraffic.stateOwner, appTraffic.scopes, appTraffic.paths
	backend := appTraffic.backend
	appTraffic.session, appTraffic.scopes, appTraffic.paths = nil, nil, nil
	appTraffic.backend = owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
		return owntraffic.Path{ID: "fixture-current", Dial: (&net.Dialer{}).DialContext}, nil
	}}
	p := owntraffic.Policy{Version: 1, Revision: policy.Revision + 2, Kind: owntraffic.PhysicalDirect, Scope: "owner"}
	err := appTraffic.admitLocked(p, true)
	appTraffic.mu.Unlock()
	defer func() {
		appTraffic.mu.Lock()
		defer appTraffic.mu.Unlock()
		appTraffic.session.Close()
		appTraffic.policy, appTraffic.session, appTraffic.state = policy, session, state
		appTraffic.stateOwner, appTraffic.scopes, appTraffic.paths = owner, scopes, paths
		appTraffic.backend = backend
	}()
	if err != nil {
		t.Fatal(err)
	}
	stale := p
	stale.Revision--
	stale.Kind = owntraffic.UnavailableWay
	stale.Reason = owntraffic.MissingSelection
	raw, _ := json.Marshal(stale)
	controller := &CoreController{}
	for _, seed := range []string{string(raw), "{malformed"} {
		req := EngineStartRequest{Opts: map[string]string{ownTrafficOption: seed}}
		if got := controller.engineStart(engine.ID(), req); got != glitchCoreResultSuccess {
			t.Errorf("own-traffic seed blocked engine start: %d", got)
		}
	}
	path, selected, current, err := OpenOwnTrafficPath(t.Context())
	if err != nil || selected == nil || path.ID != "fixture-current" || current.Revision != p.Revision || current.Kind != p.Kind {
		t.Fatalf("engine start overrode current own-traffic policy: %+v", current)
	}
	path.Release()
}

func TestOwnTrafficRelayPublishesResolverAndProxyFailures(t *testing.T) {
	for _, reason := range []owntraffic.Failure{owntraffic.BootstrapRefused, owntraffic.Identity} {
		t.Run(string(reason), func(t *testing.T) {
			broker := ownTrafficBroker{backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
				return owntraffic.Path{ID: "fixture", Dial: func(context.Context, string, string) (net.Conn, error) {
					return nil, reason
				}}, nil
			}}}
			reply := broker.open(t.Context(), owntraffic.Policy{Version: 1, Revision: 1, Scope: "owner", Kind: owntraffic.PhysicalDirect})
			if reply.Lease == nil {
				t.Fatalf("lease = %+v", reply.Result)
			}
			defer broker.session.Close()
			defer linkrelay.Close(reply.Lease.ID)
			dialer, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(reply.Lease.Port)),
				&proxy.Auth{User: reply.Lease.User, Password: reply.Lease.Password}, proxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", "[3000::1]:443"); err == nil {
				conn.Close()
				t.Fatal("proxy unexpectedly connected")
			}
			if status := broker.status(); status.Reason != reason || status.Phase != owntraffic.Waiting {
				t.Fatalf("path failure was dropped: %+v", status)
			}
		})
	}
}

func TestOwnTrafficProxyRotationKeepsOtherScopesLeased(t *testing.T) {
	address := netip.MustParseAddr("3000::1")
	broker := ownTrafficBroker{backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
		return owntraffic.Path{ID: "fixture", Dial: (&net.Dialer{}).DialContext,
			Lookup: func(_ context.Context, _ string, family owntraffic.Family) (owntraffic.Answers, error) {
				if family == owntraffic.IPv4 {
					return owntraffic.Answers{}, owntraffic.Destination
				}
				return owntraffic.Answers{Addresses: []netip.Addr{address}, TTLKnown: true}, nil
			}}, nil
	}}}
	policy := owntraffic.Policy{Version: 1, Revision: 1, Scope: "owner1", Kind: owntraffic.ExternalProxy, SystemDNS: true, Proxy: "http://proxy.test:8080"}
	first := broker.open(t.Context(), policy)
	defer broker.session.Close()
	if first.Lease == nil {
		t.Fatalf("first lease = %+v", first.Result)
	}
	defer linkrelay.Close(first.Lease.ID)
	policy.Scope = "owner2"
	second := broker.open(t.Context(), policy)
	if second.Lease == nil {
		t.Fatalf("second lease = %+v", second.Result)
	}
	defer linkrelay.Close(second.Lease.ID)
	address = netip.MustParseAddr("3000::2")
	policy.Scope = "owner1"
	rotated := broker.open(t.Context(), policy)
	if rotated.Lease == nil || rotated.Generation != second.Generation {
		t.Fatalf("proxy rotation retired other scopes: %+v", rotated.Result)
	}
	defer linkrelay.Close(rotated.Lease.ID)
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(second.Lease.Port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte{5, 1, 2}); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2)
	if _, err := io.ReadFull(conn, b); err != nil || b[1] != 2 {
		t.Fatalf("scope's listener stopped answering: %v, %v", b, err)
	}
}
