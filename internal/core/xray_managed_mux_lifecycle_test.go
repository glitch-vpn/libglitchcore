//go:build !no_xray

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

func newManagedMuxFixture(t *testing.T, dial owntraffic.Dial) (*managedMuxHandler, *xrayCore.Instance) {
	t.Helper()
	enableTestManagedSockets(t)
	const link = "vmess://01234567-89ab-cdef-0123-456789abcdef@carrier.test:443"
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	if err := xrayconfig.ApplyMux(res.Config, res.OutboundTags, res.VisionTags, 8, 0); err != nil {
		t.Fatal(err)
	}
	release, failures, err := xraydialer.BindManagedSockets(res, func(xrayconfig.ServerDialTarget) owntraffic.Dial { return dial })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	if len(failures) != 0 {
		t.Fatal(failures)
	}
	handler, inst := buildXrayMuxFixture(t, res, res.OutboundTags, nil)
	return handler.(*managedMuxHandler), inst
}

func buildXrayMuxFixture(t *testing.T, res *xrayconfig.BuildResult, managed []string, mux []xrayMuxTag) (outbound.Handler, *xrayCore.Instance) {
	t.Helper()
	cfg, err := res.Config.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := xraydialer.NewProbe(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(xraydialer.ForgetGeoLists)
	t.Cleanup(func() { _ = inst.Close() })
	if err := attachXrayMultiplex(inst, managed, mux); err != nil {
		t.Fatal(err)
	}
	manager := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	return manager.GetHandler(xrayconfig.OutboundTag), inst
}

func muxFixtureOutbound(ctx context.Context) (context.Context, xrayNet.Destination) {
	dest := xrayNet.TCPDestination(xrayNet.DomainAddress("carrier.test"), 443)
	return session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: dest}}), dest
}

func TestXrayManagedMuxLookupPrefersWarmLane(t *testing.T) {
	dialing := make(chan struct{})
	var calls atomic.Int32
	handler, _ := newManagedMuxFixture(t, func(ctx context.Context, _, _ string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			close(dialing)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		conn, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		return conn, nil
	})
	p := &handler.tcp
	ordinary := xrayDialAttribution{}
	cold, err := p.acquire(handler, ordinary, 8, false)
	if err != nil {
		t.Fatal(err)
	}
	defer p.release(cold, ordinary)
	ctx, dest := muxFixtureOutbound(t.Context())
	coldCtx, cancelCold := context.WithCancel(ctx)
	coldDone := make(chan error, 1)
	go func() {
		_, err := cold.Dial(coldCtx, dest)
		coldDone <- err
	}()
	defer func() {
		cancelCold()
		<-coldDone
	}()
	select {
	case <-dialing:
	case <-time.After(2 * time.Second):
		t.Fatal("cold carrier did not reach its dial")
	}

	// Saturation forces a second lane even if the opening carrier is treated as warm.
	warm, err := p.acquire(handler, ordinary, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer p.release(warm, ordinary)
	conn, err := warm.Dial(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	lookup := xrayDialAttribution{node: &resolvingNode{guard: &resolvingGuard{}}}
	got, err := p.acquire(handler, lookup, 8, false)
	if err != nil {
		t.Fatal(err)
	}
	defer p.release(got, lookup)
	if got != warm {
		t.Fatalf("lookup got lane %p, want warm %p (cold %p)", got, warm, cold)
	}
}

func TestXrayManagedMuxRedialRetainsEndpointAncestry(t *testing.T) {
	for _, tt := range []struct {
		name        string
		ipv4Answer  netip.Addr
		expectedErr error
	}{
		{name: "no other answer", expectedErr: owntraffic.Unavailable},
		{name: "preserves checked IPv4 answer", ipv4Answer: netip.MustParseAddr("127.0.0.1")},
	} {
		t.Run(tt.name, func(t *testing.T) { testXrayManagedMuxRedialEndpointRecursion(t, tt.ipv4Answer, tt.expectedErr) })
	}
}

func testXrayManagedMuxRedialEndpointRecursion(t *testing.T, ipv4Answer netip.Addr, expectedErr error) {
	t.Helper()
	s := owntraffic.NewSession()
	defer s.Close()
	first := xrayconfig.ServerDialTarget{Tag: "first", Host: "first.test", Link: "vmess://first"}
	second := xrayconfig.ServerDialTarget{Tag: "second", Host: "second.test", Link: "vmess://second"}
	route := ownTrafficRoute{
		session: s,
		policy: owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.Server,
			Candidates: []owntraffic.Candidate{{Engine: "xray", Link: first.Link}, {Engine: "xray", Link: second.Link}}},
	}
	if serverCacheKey(route.policy, first) == serverCacheKey(route.policy, second) {
		t.Fatal("fixture needs different endpoint keys")
	}
	client, peer := net.Pipe()
	defer peer.Close()
	var inst *xrayCore.Instance
	var dials atomic.Int32
	handler, inst := newManagedMuxFixture(t, func(ctx context.Context, _, _ string) (net.Conn, error) {
		switch dials.Add(1) {
		case 1:
			return client, nil
		case 2:
			return nil, owntraffic.Unavailable
		}
		ctx = context.WithValue(ctx, managedOutboundContextKey{}, inst)
		_, _, release, _, err := route.resolveXrayServer(ctx, second, owntraffic.Path{}, owntraffic.Path{})
		if release != nil {
			release()
		}
		return nil, err
	})
	p := &handler.tcp
	ordinary := xrayDialAttribution{}
	lane, err := p.acquire(handler, ordinary, 8, false)
	if err != nil {
		t.Fatal(err)
	}
	carrierCtx, endCarrier := context.WithCancel(t.Context())
	defer endCarrier()
	carrierCtx, dest := muxFixtureOutbound(carrierCtx)
	conn, err := lane.Dial(carrierCtx, dest)
	p.release(lane, ordinary)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Keep an unrelated lookup on the lane when the stream that needs first.test joins.
	unrelated := xrayDialAttribution{node: &resolvingNode{guard: &resolvingGuard{}}}
	other, err := p.acquire(handler, unrelated, 8, false)
	if err != nil {
		t.Fatal(err)
	}
	defer p.release(other, unrelated)
	if other != lane {
		t.Fatal("unrelated lookup did not join the warm carrier")
	}
	route.backend.ActiveServer = func(context.Context, owntraffic.Policy) (owntraffic.Path, bool) {
		return owntraffic.Path{
			ID: "active", ResolverID: "loopback-fixture",
			Dial: func(context.Context, string, string) (net.Conn, error) { return nil, owntraffic.AddressRejected },
			Lookup: func(ctx context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
				if family != owntraffic.IPv6 {
					if ipv4Answer.IsValid() && name == first.Host {
						return owntraffic.Answers{Addresses: []netip.Addr{ipv4Answer}}, nil
					}
					return owntraffic.Answers{}, owntraffic.Destination
				}
				if name == second.Host {
					xraydialer.NotifyOutboundDial(ctx, inst, first.Tag)
					ctx = context.WithValue(ctx, managedOutboundContextKey{}, inst)
					_, _, _, _, err := route.resolveXrayServer(ctx, first, owntraffic.Path{}, owntraffic.Path{})
					return owntraffic.Answers{}, err
				}
				if name != first.Host {
					return owntraffic.Answers{}, owntraffic.Destination
				}
				attribution := dialAttribution(ctx)
				admitted, err := p.acquire(handler, attribution, 8, false)
				if err != nil {
					return owntraffic.Answers{}, err
				}
				defer p.release(admitted, attribution)
				if admitted != lane {
					return owntraffic.Answers{}, errors.New("lookup did not join the warm carrier")
				}
				xraydialer.NotifyOutboundDial(ctx, inst, second.Tag)
				_ = peer.Close()
				endCarrier()
				// Native mux retries with a pool-owned context, not the lookup's context.
				redialCtx, _ := muxFixtureOutbound(t.Context())
				for range 2 {
					_, err := admitted.Dial(redialCtx, dest)
					if !errors.Is(err, owntraffic.Unavailable) {
						return owntraffic.Answers{}, fmt.Errorf("carrier redial = %w, want unavailable", err)
					}
				}
				return owntraffic.Answers{}, owntraffic.Unavailable
			},
		}, true
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	endpoint, _, release, _, err := route.resolveXrayServer(ctx, first, owntraffic.Path{}, owntraffic.Path{})
	if release != nil {
		defer release()
	}
	if ctx.Err() != nil || dials.Load() != 3 {
		t.Fatalf("cross-key recursion = %v (context: %v), carrier dials = %d, want three dials without a deadline", err, ctx.Err(), dials.Load())
	}
	if !errors.Is(err, expectedErr) {
		t.Fatalf("cross-key recursion = %v, want %v", err, expectedErr)
	}
	if ipv4Answer.IsValid() && (len(endpoint.Addresses) != 1 || endpoint.Addresses[0] != ipv4Answer) {
		t.Fatalf("IPv4 fallback = %v, want %v", endpoint.Addresses, ipv4Answer)
	}
	if lane.warm() {
		t.Fatal("carrier still warm after failed redial")
	}
}
