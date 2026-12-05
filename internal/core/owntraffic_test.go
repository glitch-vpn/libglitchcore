package core

import (
	"context"
	"encoding/json"
	"net"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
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
		reply := broker.open(policy)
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
	reply := broker.open(policy)
	if reply.Lease == nil || reply.Phase != owntraffic.Waiting || reply.Reason != "" {
		t.Fatalf("opening a listener implied a ready path: %+v", reply.Result)
	}
	defer broker.session.Close()
	defer linkrelay.Close(reply.Lease.ID)
	policy.LocalHost = "127.0.0.1"
	if got := broker.open(policy); got.Lease != nil || got.Reason != owntraffic.Stale {
		t.Fatalf("same-revision authority change = %+v", got)
	}
	policy.LocalHost = ""
	policy.Revision++
	policy.Kind, policy.Reason = owntraffic.UnavailableWay, owntraffic.MissingSelection
	if got := broker.open(policy); got.Lease != nil || got.Reason != owntraffic.MissingSelection {
		t.Fatalf("missing selection = %+v", got)
	}
	policy.Revision--
	policy.Kind, policy.Reason = owntraffic.PhysicalDirect, ""
	if got := broker.open(policy); got.Lease != nil || got.Reason != owntraffic.Stale {
		t.Fatalf("obsolete policy = %+v", got)
	}
}
