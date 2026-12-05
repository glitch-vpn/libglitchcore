//go:build !no_xray

package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	xrayCore "github.com/xtls/xray-core/core"
)

func TestXrayManagedChainSendsNumericSecondHopThroughTheFirst(t *testing.T) {
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	const response = "through both hops"
	start := func(config string, port int) {
		t.Helper()
		wire := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vmess",
			"settings":{"clients":[{"id":%q}]}}],%s}`, port, id, config)
		inst, err := xrayCore.StartInstance("json", []byte(wire))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = inst.Close() })
	}
	second := pickLoopbackPort(t)
	start(`"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]`, second)
	first := pickLoopbackPort(t)
	start(fmt.Sprintf(`"outbounds":[{"protocol":"blackhole"},{"tag":"forward","protocol":"freedom",
			"settings":{"redirect":"127.0.0.1:%d","finalRules":[{"action":"allow"}]}}],
		"routing":{"rules":[{"type":"field","ip":["3000::13/128"],"port":%q,"outboundTag":"forward"}]}`,
		second, strconv.Itoa(second)), first)

	entry := fmt.Sprintf("vmess://%s@[3000::12]:%d", id, first)
	exit := fmt.Sprintf("vmess://%s@second.test:%d", id, second)
	profile := routing.Profile{
		Tiers: []routing.Tier{{Routes: []routing.Route{{To: "chain", Match: []string{"full:chain.test"}}}}},
		Targets: &routing.Targets{
			Servers: []routing.TargetServer{{ID: "entry", Link: entry}, {ID: "exit", Link: exit}},
			Chains:  []routing.TargetChain{{ID: "chain", Hops: []string{"entry", "exit"}}},
		},
	}
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{entry}, xrayconfig.BalancerOptions{}, profile, "none")
	if err != nil {
		t.Fatal(err)
	}
	r := ownTrafficRoute{session: owntraffic.NewSession(), policy: owntraffic.Policy{
		Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.PhysicalDirect,
	}}
	defer r.session.Close()
	r.backend.Physical = func(context.Context) (owntraffic.Path, error) {
		return owntraffic.Path{ID: "underlay", ResolverID: "resolver",
			Lookup: func(_ context.Context, host string, family owntraffic.Family) (owntraffic.Answers, error) {
				if host != "second.test" {
					t.Errorf("unexpected lookup of %q", host)
				}
				if family != owntraffic.IPv6 {
					return owntraffic.Answers{}, owntraffic.Destination
				}
				return owntraffic.Answers{Addresses: []netip.Addr{netip.MustParseAddr("3000::13")}}, nil
			},
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != net.JoinHostPort("3000::12", strconv.Itoa(first)) {
					t.Errorf("unexpected physical dial to %q", addr)
					return nil, owntraffic.AddressRejected
				}
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(first)))
			},
		}, nil
	}
	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return r })
	if err != nil {
		t.Fatal(err)
	}
	defer managed.release()
	built, err := res.Config.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := xraydialer.NewProbe(built)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	managed.instance.Store(inst)
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, response)
	}))
	defer origin.Close()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return xraydialer.DialManagedTCP(ctx, inst, "rc-chain-1", addr)
	}}
	defer tr.CloseIdleConnections()
	got, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	if body, err := io.ReadAll(got.Body); err != nil || string(body) != response {
		t.Fatalf("chain body = %q, %v", body, err)
	}
}
