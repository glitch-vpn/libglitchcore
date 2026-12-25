//go:build !no_xray

package core

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
	xrayNet "github.com/xtls/xray-core/common/net"
	xraySession "github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	xrayProxy "github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

func TestXrayManagedChainSendsNamedAndNumericSecondHopThroughTheFirst(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	const response = "through both hops"

	second := startLocalVMessServer(t, id, "")
	first := startLocalVMessServer(t, id, fmt.Sprintf(`"outbounds":[
			{"protocol":"freedom","settings":{"firewall":[{"action":"block","delay":0,"logLevel":"none"}]}},
			{"tag":"forward-hop","protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","firewall":[{"action":"allow"}]}}
		],
		"routing":{"rules":[
			{"type":"field","domain":["full:second.test"],"port":%q,"outboundTag":"forward-hop"},
			{"type":"field","ip":["3000::13/128"],"port":%q,"outboundTag":"forward-hop"}
		]}`, second, strconv.Itoa(second), strconv.Itoa(second)))

	entry := fmt.Sprintf("vmess://%s@[3000::12]:%d", id, first)
	namedExit := fmt.Sprintf("vmess://%s@second.test:%d", id, second)
	numericExit := fmt.Sprintf("vmess://%s@[3000::13]:%d", id, second)
	profile := routing.Profile{
		Tiers: []routing.Tier{{Routes: []routing.Route{
			{To: "named-chain", Match: []string{"full:named.chain.test"}},
			{To: "numeric-chain", Match: []string{"full:numeric.chain.test"}},
		}}},
		Targets: &routing.Targets{
			Servers: []routing.TargetServer{
				{ID: "entry", Link: entry},
				{ID: "named-exit", Link: namedExit},
				{ID: "numeric-exit", Link: numericExit},
			},
			Chains: []routing.TargetChain{
				{ID: "named-chain", Hops: []string{"entry", "named-exit"}},
				{ID: "numeric-chain", Hops: []string{"entry", "numeric-exit"}},
			},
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
			Lookup: func(_ context.Context, host string, _ owntraffic.Family) (owntraffic.Answers, error) {
				t.Errorf("device resolver saw later hop %q under Direct", host)
				return owntraffic.Answers{}, owntraffic.Destination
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
	inst, err := xraydialer.NewProbe(built, nil)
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

	// Both chains work under Direct with no resolver configured:
	// rc-named-chain-1 sends "second.test:<port>" to hop 0 as a domain name;
	// rc-numeric-chain-1 sends "[3000::13]:<port>" as a checked literal.
	for _, tag := range []string{"rc-named-chain-1", "rc-numeric-chain-1"} {
		tr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return xraydialer.DialManagedTCP(ctx, inst, tag, addr)
		}, DisableKeepAlives: true}
		got, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(origin.URL)
		tr.CloseIdleConnections()
		if err != nil {
			t.Fatalf("%s: %v", tag, err)
		}
		body, err := io.ReadAll(got.Body)
		got.Body.Close()
		if err != nil || string(body) != response {
			t.Fatalf("%s body = %q, %v", tag, body, err)
		}
	}
}

func TestXrayManagedChainCarriesUDPThroughPreviousHop(t *testing.T) {
	enableTestManagedSockets(t)
	const method = "chacha20-ietf-poly1305"
	const password = "chain-udp-fixture-password"

	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteTo(append([]byte("udp-echo:"), buf[:n]...), addr)
		}
	}()

	startSS := func(config string) int {
		t.Helper()
		port := pickLoopbackPort(t)
		wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"shadowsocks",
			"settings":{"method":%q,"password":%q,"network":"tcp,udp"}}],%s}`, port, method, password, config)
		inst, err := xrayCore.StartInstance("json", []byte(wire))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = inst.Close() })
		return port
	}

	second := startSS(`"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]`)
	first := startSS(fmt.Sprintf(`"outbounds":[
			{"protocol":"freedom","settings":{"firewall":[{"action":"block","delay":0,"logLevel":"none"}]}},
			{"tag":"forward","protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","firewall":[{"action":"allow"}]}}
		],
		"routing":{"rules":[{"type":"field","ip":["3000::13/128"],"port":%q,"outboundTag":"forward"}]}`,
		second, strconv.Itoa(second)))

	entry := fmt.Sprintf("ss://%s:%s@[3000::12]:%d", method, password, first)
	exit := fmt.Sprintf("ss://%s:%s@[3000::13]:%d", method, password, second)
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
	r := ownTrafficRoute{
		session: owntraffic.NewSession(),
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.PhysicalDirect},
		backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{
				ID: "underlay",
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr != net.JoinHostPort("3000::12", strconv.Itoa(first)) {
						t.Errorf("unexpected physical %s dial to %q", network, addr)
						return nil, owntraffic.AddressRejected
					}
					return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(first)))
				},
			}, nil
		}},
	}
	defer r.session.Close()
	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return r })
	if err != nil {
		t.Fatal(err)
	}
	defer managed.release()
	built, err := res.Config.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := xraydialer.NewProbe(built, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	managed.instance.Store(inst)
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := xraydialer.DialManaged(ctx, inst, "rc-chain-1", "udp", udpEcho.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello-udp")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("chained UDP read = %v", err)
	}
	if string(buf[:n]) != "udp-echo:hello-udp" {
		t.Fatalf("chained UDP reply = %q, want %q", buf[:n], "udp-echo:hello-udp")
	}
}

func TestXrayManagedUnmanageableOutboundFailsAloneAndSessionStarts(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	port := startLocalVMessServer(t, id, "")
	goodLink := fmt.Sprintf("vmess://%s@good.test:%d", id, port)
	echLink := fmt.Sprintf("vmess://%s@ech.test:443?security=tls&ech=https%%3A%%2F%%2Fresolver.test%%2Fdns-query", id)

	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{goodLink, echLink}, xrayconfig.BalancerOptions{}, routing.Profile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	checkedIP := netip.MustParseAddr("3000::12")
	r := ownTrafficRoute{
		session: owntraffic.NewSession(),
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.PhysicalDirect},
		backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{
				ID: "underlay", ResolverID: "system",
				Lookup: func(_ context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
					if name != "good.test" {
						t.Errorf("unmanageable outbound triggered lookup for %q", name)
						return owntraffic.Answers{}, owntraffic.AddressRejected
					}
					if family != owntraffic.IPv6 {
						return owntraffic.Answers{}, owntraffic.Destination
					}
					return owntraffic.Answers{Addresses: []netip.Addr{checkedIP}}, nil
				},
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr != net.JoinHostPort("3000::12", strconv.Itoa(port)) {
						t.Errorf("unexpected physical dial to %q", addr)
						return nil, owntraffic.AddressRejected
					}
					return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				},
			}, nil
		}},
	}
	defer r.session.Close()
	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return r })
	if err != nil {
		t.Fatalf("bindXrayManagedSession failed whole start: %v", err)
	}
	defer managed.release()
	built, err := res.Config.Build()
	if err != nil {
		t.Fatalf("xray Build = %v", err)
	}
	inst, err := xraydialer.NewProbe(built, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	managed.instance.Store(inst)
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "good-outbound")
	}))
	defer origin.Close()

	goodTr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return xraydialer.DialManagedTCP(ctx, inst, "proxy-0", addr)
	}, DisableKeepAlives: true}
	defer goodTr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: goodTr, Timeout: 5 * time.Second}).Get(origin.URL)
	if err != nil {
		t.Fatalf("good outbound failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "good-outbound" {
		t.Fatalf("good outbound body = %q, %v", body, err)
	}

	badTr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return xraydialer.DialManagedTCP(ctx, inst, "proxy-1", addr)
	}, DisableKeepAlives: true}
	defer badTr.CloseIdleConnections()
	if resp, err := (&http.Client{Transport: badTr, Timeout: 5 * time.Second}).Get(origin.URL); err == nil {
		resp.Body.Close()
		t.Fatal("disabled dynamic-ECH outbound unexpectedly connected")
	} else if !errors.Is(err, owntraffic.Unsupported) {
		t.Fatalf("disabled outbound error = %v, want Unsupported", err)
	}
}

func TestXrayManagedStartFailsWhenNoMainExitCanBeManaged(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	echLinkA := fmt.Sprintf("vmess://%s@ech-a.test:443?security=tls&ech=https%%3A%%2F%%2Fresolver.test%%2Fdns-query", id)
	echLinkB := fmt.Sprintf("vmess://%s@ech-b.test:443?security=tls&ech=https%%3A%%2F%%2Fresolver.test%%2Fdns-query", id)

	for name, links := range map[string][]string{
		"single": {echLinkA},
		"pool":   {echLinkA, echLinkB},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := xrayconfig.BuildConfigWithManagedServerDials(links, xrayconfig.BalancerOptions{}, routing.Profile{}, "none")
			if err != nil {
				t.Fatal(err)
			}
			managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return ownTrafficRoute{} })
			if managed != nil {
				managed.release()
			}
			if !errors.Is(err, owntraffic.Unsupported) {
				t.Fatalf("bindXrayManagedSession(%s) = %v, want %v", name, err, owntraffic.Unsupported)
			}
		})
	}
}

func TestXrayManagedFailedProxyStartReleasesMarker(t *testing.T) {
	enableTestManagedSockets(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const link = "vless://01234567-89ab-cdef-0123-456789abcdef@127.0.0.1:443"
	port := listener.Addr().(*net.TCPAddr).Port
	for _, tc := range []struct {
		name, link, wantErr string
		port                int
	}{
		{"inbound", link, "proxy inbound:", 65536},
		{"build", link + "?type=xhttp&mode=invalid", "Config build failed:", port},
		{"start", link, "port in use:", port},
	} {
		t.Run(tc.name, func(t *testing.T) {
			links := []string{tc.link}
			res, err := xrayconfig.BuildConfigWithManagedServerDials(links, xrayconfig.BalancerOptions{}, routing.Profile{}, "none")
			if err != nil {
				t.Fatal(err)
			}
			_, err = (&engineSession{links: links, opts: engineOpts{managedServerDNS: true, proxyPort: tc.port}}).startXray(res, false)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("start error = %v, want %q", err, tc.wantErr)
			}

			stream := res.Config.OutboundConfigs[0].StreamSetting
			if stream == nil || stream.SocketSettings == nil || stream.SocketSettings.Interface == "" {
				t.Fatal("failed start did not bind a managed marker")
			}
			opts := &internet.SocketConfig{Interface: stream.SocketSettings.Interface}
			dest := xrayNet.TCPDestination(xrayNet.ParseAddress("unrelated.test"), 443)
			conn, err := internet.DialSystem(t.Context(), dest, opts)
			if conn != nil {
				conn.Close()
			}
			if !errors.Is(err, owntraffic.Stale) {
				t.Fatalf("marker after failed start = %v, want Stale", err)
			}
		})
	}
}

func TestXrayManagedBalancerFallbackScopedToOwnSelector(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	echA := fmt.Sprintf("vmess://%s@ech-a.test:443?security=tls&ech=https%%3A%%2F%%2Fresolver.test%%2Fdns-query", id)
	echB := fmt.Sprintf("vmess://%s@ech-b.test:443?security=tls&ech=https%%3A%%2F%%2Fresolver.test%%2Fdns-query", id)
	mainGood := fmt.Sprintf("vmess://%s@main-good.test:443", id)
	groupGood := fmt.Sprintf("vmess://%s@group-good.test:443", id)

	profile := routing.Profile{
		Tiers: []routing.Tier{{Routes: []routing.Route{
			{To: "mixed", Match: []string{"full:mixed.example.test"}},
			{To: "dead", Match: []string{"full:dead.example.test"}},
		}}},
		Targets: &routing.Targets{
			Servers: []routing.TargetServer{
				{ID: "bad1", Link: echA},
				{ID: "bad2", Link: echB},
				{ID: "good1", Link: groupGood},
			},
			Groups: []routing.TargetGroup{
				{ID: "mixed", Servers: []string{"bad1", "good1"}},
				{ID: "dead", Servers: []string{"bad1", "bad2"}},
			},
		},
	}

	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{echA, mainGood}, xrayconfig.BalancerOptions{}, profile, "none")
	if err != nil {
		t.Fatal(err)
	}
	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return ownTrafficRoute{} })
	if err != nil {
		t.Fatalf("bindXrayManagedSession: %v", err)
	}
	defer managed.release()

	type balancerChoice struct {
		fallback string
		selector string
	}
	want := map[string]balancerChoice{
		"vpn":      {"proxy-1", "proxy-"},
		"rb-mixed": {"rg-mixed-1", "rg-mixed-"},
		"rb-dead":  {"rg-dead-0", "rg-dead-"},
	}
	for _, bal := range res.Config.RouterConfig.Balancers {
		if expected, ok := want[bal.Tag]; ok {
			if bal.FallbackTag != expected.fallback || !slices.Equal(bal.Selectors, []string{expected.selector}) {
				t.Fatalf("balancer %s fallback=%q selectors=%v, want %+v", bal.Tag, bal.FallbackTag, bal.Selectors, expected)
			}
			delete(want, bal.Tag)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing balancers: %v", want)
	}
	deadMembers := map[string]bool{"rg-dead-0": true, "rg-dead-1": true}
	for _, ob := range res.Config.OutboundConfigs {
		if !strings.HasPrefix(ob.Tag, "rg-dead-") {
			continue
		}
		delete(deadMembers, ob.Tag)
		marker := ob.StreamSetting.SocketSettings.Interface
		dest := xrayNet.TCPDestination(xrayNet.ParseAddress("127.0.0.1"), 1)
		conn, err := internet.DialSystem(t.Context(), dest, &internet.SocketConfig{Interface: marker})
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, owntraffic.Unsupported) {
			t.Fatalf("dead group member %s dial = %v, want Unsupported", ob.Tag, err)
		}
	}

	if len(deadMembers) != 0 {
		t.Fatalf("missing dead group members: %v", deadMembers)
	}

	route, err := res.Config.RouterConfig.Build()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range route.Rule {
		if rule.GetBalancingTag() != "rb-dead" {
			continue
		}
		for _, domain := range rule.Domain {
			if domain.GetCustom().GetValue() == "dead.example.test" {
				return
			}
		}
	}
	t.Fatal("dead.example.test does not route through rb-dead")
}

func TestXrayManagedSocks5UDPRelaySurvivesQuietOneWayTraffic(t *testing.T) {
	enableTestManagedSockets(t)
	budget := shortXraySocketSetupBudget(t)
	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	oneWay := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			if string(buf[:n]) == "one-way" {
				oneWay <- struct{}{}
				continue
			}
			_, _ = udpEcho.WriteTo(append([]byte("socks-udp:"), buf[:n]...), addr)
		}
	}()

	socksPort := pickLoopbackPort(t)
	wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks",
		"settings":{"auth":"password","accounts":[{"user":"alice","pass":"secret"}],"udp":true,"ip":"127.0.0.1"}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, socksPort)
	socksInst, err := xrayCore.StartInstance("json", []byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socksInst.Close() })

	link := fmt.Sprintf("socks5://alice:secret@socks.test:%d", socksPort)
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link}, xrayconfig.BalancerOptions{}, routing.Profile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	checkedIP := netip.MustParseAddr("3000::12")
	var lookups, udpRelayDials atomic.Int32
	r := ownTrafficRoute{
		session: owntraffic.NewSession(),
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.PhysicalDirect},
		backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{
				ID: "underlay", ResolverID: "system",
				Lookup: func(_ context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
					lookups.Add(1)
					if name != "socks.test" {
						t.Errorf("unexpected DNS lookup for %q", name)
						return owntraffic.Answers{}, owntraffic.AddressRejected
					}
					if family != owntraffic.IPv6 {
						return owntraffic.Answers{}, owntraffic.Destination
					}
					return owntraffic.Answers{Addresses: []netip.Addr{checkedIP}}, nil
				},
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if network == "tcp" {
						if addr != net.JoinHostPort("3000::12", strconv.Itoa(socksPort)) {
							t.Errorf("unexpected TCP dial to %q", addr)
							return nil, owntraffic.AddressRejected
						}
						return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)))
					}
					if network == "udp" {
						udpRelayDials.Add(1)
						return (&net.Dialer{}).DialContext(ctx, network, addr)
					}
					return nil, owntraffic.Unsupported
				},
			}, nil
		}},
	}
	defer r.session.Close()
	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return r })
	if err != nil {
		t.Fatal(err)
	}
	defer managed.release()
	built, err := res.Config.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := xraydialer.NewProbe(built, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	managed.instance.Store(inst)
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), budget+6*time.Second)
	defer cancel()
	conn, err := xraydialer.DialManaged(ctx, inst, xrayconfig.OutboundTag, "udp", udpEcho.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("one-way")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-oneWay:
	case <-ctx.Done():
		t.Fatal("first datagram did not reach the SOCKS5 relay")
	}
	select {
	case <-time.After(budget + 100*time.Millisecond):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("SOCKS5 UDP read = %v", err)
	}
	if string(buf[:n]) != "socks-udp:ping" {
		t.Fatalf("SOCKS5 UDP reply = %q, want socks-udp:ping", buf[:n])
	}
	if lookups.Load() != 2 || udpRelayDials.Load() == 0 {
		t.Fatalf("lookups=%d udpRelayDials=%d", lookups.Load(), udpRelayDials.Load())
	}
}

func TestXrayDialConnUnwrapsToTCPConnForVisionSplice(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	want := raw.(*net.TCPConn)
	wrapped := xrayTLS.Client(&xrayDialConn{Conn: want, release: func() {}}, &tls.Config{ServerName: "entry.test"})
	got, _, _ := xrayProxy.UnwrapRawConn(wrapped)
	if got != want {
		t.Fatalf("UnwrapRawConn(xrayDialConn) = %T (%p), want *net.TCPConn (%p)", got, got, want)
	}
}

func testSelfSignedCertPEM(t *testing.T, name string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

type trackedCloseConn struct {
	net.Conn
	once    sync.Once
	onClose func()
	onRead  func(int)
}

func (c *trackedCloseConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.onRead != nil {
		c.onRead(n)
	}
	return n, err
}

func (c *trackedCloseConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

func TestXrayManagedFailedHandshakeClosesSockets(t *testing.T) {
	enableTestManagedSockets(t)
	t.Cleanup(testsupport.SetChromeQUICIdleTimeout(400 * time.Millisecond))
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	wrongPin := strings.Repeat("0", 64)
	cert, key := testSelfSignedCertPEM(t, "entry.test")

	cases := []struct {
		name   string
		stream string
		query  string
	}{
		{
			name:   "tcp_tls",
			stream: fmt.Sprintf(`{"network":"tcp","security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key),
			query:  "type=tcp&security=tls&pcs=" + wrongPin,
		},
		{
			name:   "httpupgrade_tls",
			stream: fmt.Sprintf(`{"network":"httpupgrade","httpupgradeSettings":{"path":"/up"},"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key),
			query:  "type=httpupgrade&path=/up&security=tls&fp=chrome&pcs=" + wrongPin,
		},
		{
			name:   "websocket_utls",
			stream: fmt.Sprintf(`{"network":"ws","wsSettings":{"path":"/ws"},"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key),
			query:  "type=ws&path=/ws&security=tls&fp=chrome&pcs=" + wrongPin,
		},
		{
			name:   "xhttp_utls",
			stream: fmt.Sprintf(`{"network":"xhttp","xhttpSettings":{"path":"/xh"},"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key),
			query:  "type=xhttp&path=/xh&security=tls&fp=chrome&pcs=" + wrongPin,
		},
		{
			name:   "xhttp_h3",
			stream: fmt.Sprintf(`{"network":"xhttp","xhttpSettings":{"path":"/xh"},"security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key),
			query:  "type=xhttp&path=/xh&security=tls&alpn=h3&pcs=" + wrongPin,
		},
		{
			name:   "grpc_tls",
			stream: fmt.Sprintf(`{"network":"grpc","grpcSettings":{"serviceName":"svc"},"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key),
			query:  "type=grpc&serviceName=svc&security=tls&fp=chrome&pcs=" + wrongPin,
		},
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "never")
	}))
	defer origin.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := pickLoopbackPort(t)
			wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
				"settings":{"clients":[{"id":%q}],"decryption":"none"},"streamSettings":%s}],
				"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, port, id, tc.stream)
			srv, err := xrayCore.StartInstance("json", []byte(wire))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })

			var open, total, received atomic.Int32
			var dials sync.Mutex
			requestOver := false
			link := fmt.Sprintf("vless://%s@entry.test:%d?%s", id, port, tc.query)
			dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
				ep := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}
				return func(ctx context.Context, network, addr string) (net.Conn, error) {
					return xraydialer.DialChecked(ctx, ep, network, addr, func(ctx context.Context, network, _ string) (net.Conn, error) {
						raw, err := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
						if err != nil {
							return nil, err
						}
						dials.Lock()
						defer dials.Unlock()
						if requestOver {
							raw.Close()
							return nil, net.ErrClosed
						}
						total.Add(1)
						open.Add(1)
						return &trackedCloseConn{
							Conn: raw, onClose: func() { open.Add(-1) },
							onRead: func(n int) { received.Add(int32(n)) },
						}, nil
					})
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			defer dialer.Release()

			tr := &http.Transport{DialContext: dialer.Dial, DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			reqCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, origin.URL, nil)
			if resp, err := (&http.Client{Transport: tr}).Do(req); err == nil {
				resp.Body.Close()
				t.Fatal("wrong pin unexpectedly connected")
			}
			// An XHTTP upload may still dial after the request has failed.
			dials.Lock()
			requestOver = true
			dials.Unlock()

			if total.Load() == 0 {
				t.Fatal("never attempted a managed socket")
			}
			if tc.name == "xhttp_h3" {
				if received.Load() == 0 {
					t.Fatal("QUIC handshake never heard from its peer")
				}
			}
			deadline := time.Now().Add(3 * time.Second)
			for open.Load() != 0 && time.Now().Before(deadline) {
				if tc.name != "xhttp_h3" {
					runtime.GC()
				}
				time.Sleep(20 * time.Millisecond)
			}
			if open.Load() != 0 {
				t.Fatalf("%s leaked %d managed sockets after failed handshake (total=%d)", tc.name, open.Load(), total.Load())
			}
		})
	}
}

func testSelfSignedCertWithPin(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	certPEM, keyPEM := testSelfSignedCertPEM(t, name)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return cert, hex.EncodeToString(sum[:])
}

func startLineEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					if _, err := fmt.Fprintf(c, "echo:%s\n", sc.Text()); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestXrayManagedXHTTPSharedH2SurvivesFirstFlowError(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	echoAddr := startLineEchoServer(t)

	// Backend VLESS+xhttp server over h2c on loopback.
	backendPort := pickLoopbackPort(t)
	wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
		"settings":{"clients":[{"id":%q}],"decryption":"none"},
		"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/xh","mode":"packet-up"}}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, backendPort, id)
	srv, err := xrayCore.StartInstance("json", []byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	backendAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(backendPort))
	backendTransport := &http.Transport{}
	t.Cleanup(backendTransport.CloseIdleConnections)

	var failFirstSession atomic.Bool
	var firstSession atomic.Value
	firstSession.Store("")
	abortFirstGet := make(chan struct{})
	abortFirstGetOnce := sync.OnceFunc(func() { close(abortFirstGet) })

	// TLS h2 front proxy that answers 502 to flow 1's later upload POST and resets flow 1's GET stream while forwarding everything else.
	cert, pin := testSelfSignedCertWithPin(t, "entry.test")
	frontLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = frontLn.Close() })
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isFirstGet := false
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/xh/") {
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/xh/"), "/")
			if len(parts) > 0 && parts[0] != "" {
				if firstSession.CompareAndSwap("", parts[0]) {
					isFirstGet = true
				}
			}
		}
		if failFirstSession.Load() && r.Method == http.MethodPost {
			if sid, _ := firstSession.Load().(string); sid != "" && strings.HasPrefix(r.URL.Path, "/xh/"+sid+"/") {
				abortFirstGetOnce()
				http.Error(w, "upstream error", http.StatusBadGateway)
				return
			}
		}
		reqCtx := r.Context()
		var cancelReq context.CancelFunc
		if isFirstGet {
			reqCtx, cancelReq = context.WithCancel(reqCtx)
			defer cancelReq()
			go func() {
				select {
				case <-abortFirstGet:
					cancelReq()
				case <-reqCtx.Done():
				}
			}()
		}
		outReq, err := http.NewRequestWithContext(reqCtx, r.Method, "http://"+backendAddr+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		outReq.Header = r.Header.Clone()
		outReq.Host = r.Host
		resp, err := backendTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}
		buf := make([]byte, 4096)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			if rerr != nil {
				if isFirstGet && failFirstSession.Load() {
					// Reset only flow 1's h2 stream (RST_STREAM) so flow 1 ends with a transport error.
					panic(http.ErrAbortHandler)
				}
				return
			}
		}
	})
	httpSrv := &http.Server{Handler: handler}
	if err := http2.ConfigureServer(httpSrv, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = httpSrv.Close() })
	go func() { _ = httpSrv.Serve(frontLn) }()

	frontPort := frontLn.Addr().(*net.TCPAddr).Port
	var dials, open atomic.Int32
	extra := `{"xmux":{"maxConcurrency":"4"}}`
	link := fmt.Sprintf("vless://%s@entry.test:%d?type=xhttp&path=/xh&mode=packet-up&security=tls&alpn=h2&pcs=%s&extra=%s", id, frontPort, pin, extra)
	dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
		ep := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return xraydialer.DialChecked(ctx, ep, network, addr, func(ctx context.Context, network, _ string) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, network, frontLn.Addr().String())
				if err != nil {
					return nil, err
				}
				dials.Add(1)
				open.Add(1)
				return &trackedCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}, nil
			})
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Release()

	ctx1, cancel1 := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel1()
	ctx2, cancel2 := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel2()

	// Flow 1 opens the shared h2 TCP connection.
	flow1, err := dialer.Dial(ctx1, "tcp", echoAddr)
	if err != nil {
		t.Fatalf("flow1 dial: %v", err)
	}
	defer flow1.Close()
	r1 := bufio.NewReader(flow1)
	if _, err := io.WriteString(flow1, "f1-init\n"); err != nil {
		t.Fatalf("flow1 write: %v", err)
	}
	if line, err := r1.ReadString('\n'); err != nil || line != "echo:f1-init\n" {
		t.Fatalf("flow1 read = %q, %v", line, err)
	}

	// Flow 2 shares the same h2 TCP connection opened by flow 1.
	flow2, err := dialer.Dial(ctx2, "tcp", echoAddr)
	if err != nil {
		t.Fatalf("flow2 dial: %v", err)
	}
	defer flow2.Close()
	r2 := bufio.NewReader(flow2)
	if _, err := io.WriteString(flow2, "f2-before\n"); err != nil {
		t.Fatalf("flow2 write: %v", err)
	}
	if line, err := r2.ReadString('\n'); err != nil || line != "echo:f2-before\n" {
		t.Fatalf("flow2 read = %q, %v", line, err)
	}
	if dials.Load() != 1 {
		t.Fatalf("expected flows 1 and 2 to share one h2 connection, got %d dials", dials.Load())
	}

	// Force flow 1's upload POST to fail with 502 and reset flow 1's stream so flow 1 ends with an error (SubmitError).
	failFirstSession.Store(true)
	_, _ = io.WriteString(flow1, "f1-fail\n")
	if _, err := r1.ReadString('\n'); err == nil {
		t.Fatal("flow1 unexpectedly survived 502 upload error")
	}
	_ = flow1.Close()

	// Flow 2 must keep working over the same shared h2 connection.
	if _, err := io.WriteString(flow2, "f2-after\n"); err != nil {
		t.Fatalf("flow2 write after flow1 error: %v", err)
	}
	if line, err := r2.ReadString('\n'); err != nil || line != "echo:f2-after\n" {
		t.Fatalf("flow2 read after flow1 error = %q, %v", line, err)
	}
	if dials.Load() != 1 || open.Load() != 1 {
		t.Fatalf("shared h2 connection was disrupted: dials=%d open=%d, want 1 and 1", dials.Load(), open.Load())
	}
}

func TestXrayManagedGRPCRedialAfterGOAWAYKeepsDrainingStreamsOpen(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	echoAddr := startLineEchoServer(t)

	// Backend VLESS+gRPC server over plaintext h2c on loopback.
	backendPort := pickLoopbackPort(t)
	wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
		"settings":{"clients":[{"id":%q}],"decryption":"none"},
		"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"svc"}}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, backendPort, id)
	srv, err := xrayCore.StartInstance("json", []byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	// xray opens a gRPC listener after its start has returned. A connection the
	// front could not pass on would be its first, the one that sends the GOAWAY.
	waitFor(t, "the gRPC server to listen", func() bool {
		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(backendPort)))
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})

	// TLS front proxy forwarding raw HTTP/2 frames so the test can inject a graceful GOAWAY on conn 1.
	cert, pin := testSelfSignedCertWithPin(t, "entry.test")
	frontLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = frontLn.Close() })

	sendGoAway := make(chan struct{})
	goAwaySent := make(chan struct{})
	var connNum atomic.Int32
	go func() {
		for {
			clientConn, err := frontLn.Accept()
			if err != nil {
				return
			}
			n := connNum.Add(1)
			go func(clientConn net.Conn, connIdx int32) {
				defer clientConn.Close()
				backConn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(backendPort)))
				if err != nil {
					return
				}
				defer backConn.Close()

				var writeMu sync.Mutex
				if connIdx == 1 {
					go func() {
						select {
						case <-sendGoAway:
							// RFC 7540 §6.8 graceful GOAWAY (NO_ERROR, LastStreamID=1):
							// keep stream 1 open while forcing grpc-go to redial for new streams.
							var frame [17]byte
							frame[2] = 8    // payload length = 8
							frame[3] = 0x07 // frame type = GOAWAY
							binary.BigEndian.PutUint32(frame[9:13], 1)
							writeMu.Lock()
							_, _ = clientConn.Write(frame[:])
							writeMu.Unlock()
							close(goAwaySent)
						case <-t.Context().Done():
						}
					}()
				}

				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(backConn, clientConn)
					done <- struct{}{}
				}()
				go func() {
					// Relay backend -> client frame by frame under writeMu so GOAWAY never splits a frame.
					var hdr [9]byte
					for {
						if _, err := io.ReadFull(backConn, hdr[:]); err != nil {
							break
						}
						length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
						payload := make([]byte, length)
						if _, err := io.ReadFull(backConn, payload); err != nil {
							break
						}
						writeMu.Lock()
						_, w1 := clientConn.Write(hdr[:])
						var w2 error
						if w1 == nil && length > 0 {
							_, w2 = clientConn.Write(payload)
						}
						writeMu.Unlock()
						if w1 != nil || w2 != nil {
							break
						}
					}
					done <- struct{}{}
				}()
				<-done
			}(clientConn, n)
		}
	}()

	frontPort := frontLn.Addr().(*net.TCPAddr).Port
	var dials, open atomic.Int32
	link := fmt.Sprintf("vless://%s@entry.test:%d?type=grpc&serviceName=svc&security=tls&pcs=%s", id, frontPort, pin)
	dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
		ep := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return xraydialer.DialChecked(ctx, ep, network, addr, func(ctx context.Context, network, _ string) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, network, frontLn.Addr().String())
				if err != nil {
					return nil, err
				}
				dials.Add(1)
				open.Add(1)
				return &trackedCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}, nil
			})
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Release()

	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()

	// Stream 1 opens gRPC connection 1.
	stream1, err := dialer.Dial(ctx, "tcp", echoAddr)
	if err != nil {
		t.Fatalf("stream1 dial: %v", err)
	}
	defer stream1.Close()
	r1 := bufio.NewReader(stream1)
	if _, err := io.WriteString(stream1, "s1-before\n"); err != nil {
		t.Fatalf("stream1 write: %v", err)
	}
	if line, err := r1.ReadString('\n'); err != nil || line != "echo:s1-before\n" {
		t.Fatalf("stream1 read = %q, %v", line, err)
	}

	// Send GOAWAY on connection 1, then open stream 2 so grpc-go redials connection 2.
	close(sendGoAway)
	select {
	case <-goAwaySent:
	case <-ctx.Done():
		t.Fatal("the first connection did not send the GOAWAY")
	}
	time.Sleep(50 * time.Millisecond)

	// Stream 2 triggers and runs on the redialed connection 2.
	stream2, err := dialer.Dial(ctx, "tcp", echoAddr)
	if err != nil {
		t.Fatalf("stream2 dial: %v", err)
	}
	r2 := bufio.NewReader(stream2)
	if _, err := io.WriteString(stream2, "s2-ok\n"); err != nil {
		t.Fatalf("stream2 write: %v", err)
	}
	if line, err := r2.ReadString('\n'); err != nil || line != "echo:s2-ok\n" {
		t.Fatalf("stream2 read = %q, %v", line, err)
	}
	_ = stream2.Close()
	if dials.Load() < 2 {
		t.Fatalf("grpc did not redial after GOAWAY (dials=%d)", dials.Load())
	}

	// Stream 1 on the draining connection 1 must still be open and usable.
	_ = stream1.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(stream1, "s1-after\n"); err != nil {
		t.Fatalf("stream1 write after GOAWAY redial: %v", err)
	}
	if line, err := r1.ReadString('\n'); err != nil || line != "echo:s1-after\n" {
		t.Fatalf("stream1 read after GOAWAY redial = %q, %v", line, err)
	}
}

// A chained outbound's synthetic connection has no local UDP port.
type chainedUDPConn struct{ net.Conn }

func (*chainedUDPConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero} }

func TestXrayManagedXHTTPSharedH3SurvivesFirstFlowError(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	echoAddr := startLineEchoServer(t)

	certPEM, keyPEM := testSelfSignedCertPEM(t, "entry.test")
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	pin := hex.EncodeToString(sum[:])

	port := pickLoopbackPort(t)
	wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
		"settings":{"clients":[{"id":%q}],"decryption":"none"},
		"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/h3","mode":"packet-up","scMaxEachPostBytes":128},"security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":[%q],"key":[%q]}]}}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, port, id, certPEM, keyPEM)
	srv, err := xrayCore.StartInstance("json", []byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	var dials, open atomic.Int32
	dialContext := make(chan context.Context, 1)
	extra := `{"xmux":{"maxConcurrency":"4"}}`
	link := fmt.Sprintf("vless://%s@entry.test:%d?type=xhttp&path=/h3&mode=packet-up&security=tls&alpn=h3&pcs=%s&extra=%s", id, port, pin, extra)
	dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
		ep := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return xraydialer.DialChecked(ctx, ep, network, addr, func(ctx context.Context, network, _ string) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err != nil {
					return nil, err
				}
				if dials.Add(1) == 1 {
					dialContext <- ctx
				}
				open.Add(1)
				return &chainedUDPConn{&trackedCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}}, nil
			})
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Release()

	ctx1, cancel1 := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel1()
	ctx2, cancel2 := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel2()

	flow1, err := dialer.Dial(ctx1, "tcp", echoAddr)
	if err != nil {
		t.Fatalf("flow1 dial: %v", err)
	}
	defer flow1.Close()
	r1 := bufio.NewReader(flow1)
	if _, err := io.WriteString(flow1, "h3-f1\n"); err != nil {
		t.Fatalf("flow1 write: %v", err)
	}
	if line, err := r1.ReadString('\n'); err != nil || line != "echo:h3-f1\n" {
		t.Fatalf("flow1 read = %q, %v", line, err)
	}

	flow2, err := dialer.Dial(ctx2, "tcp", echoAddr)
	if err != nil {
		t.Fatalf("flow2 dial: %v", err)
	}
	defer flow2.Close()
	r2 := bufio.NewReader(flow2)
	if _, err := io.WriteString(flow2, "h3-f2-before\n"); err != nil {
		t.Fatalf("flow2 write: %v", err)
	}
	if line, err := r2.ReadString('\n'); err != nil || line != "echo:h3-f2-before\n" {
		t.Fatalf("flow2 read = %q, %v", line, err)
	}
	if dials.Load() != 1 {
		t.Fatalf("expected flows 1 and 2 to share one h3 UDP socket, got %d dials", dials.Load())
	}

	_, _ = io.WriteString(flow1, strings.Repeat("a", 512)+"\n")
	time.Sleep(80 * time.Millisecond)
	_, _ = io.WriteString(flow1, strings.Repeat("b", 512)+"\n")
	if _, err := r1.ReadString('\n'); err == nil {
		t.Fatal("flow1 unexpectedly survived oversized packet-up POST")
	}
	if ctx1.Err() != nil {
		t.Fatalf("flow1 failed via context cancellation (%v) instead of an HTTP/3 error", ctx1.Err())
	}
	// Deliver the outbound failure to the dialling flow's actual tracker.
	xraySession.SubmitOutboundErrorToOriginator(<-dialContext, errors.New("upload failed"))
	_ = flow1.Close()

	if _, err := io.WriteString(flow2, "h3-f2-after\n"); err != nil {
		t.Fatalf("flow2 write after flow1 error: %v", err)
	}
	if line, err := r2.ReadString('\n'); err != nil || line != "echo:h3-f2-after\n" {
		t.Fatalf("flow2 read after flow1 error = %q, %v", line, err)
	}
	if dials.Load() != 1 || open.Load() != 1 {
		t.Fatalf("shared h3 socket was disrupted: dials=%d open=%d, want 1 and 1", dials.Load(), open.Load())
	}
}

func TestXrayManagedXHTTPDownloadHandshakeFailureReleasesSocket(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	wrongPin := strings.Repeat("0", 64)
	upCert, upPin := testSelfSignedCertWithPin(t, "entry.test")
	dlCertPEM, dlKeyPEM := testSelfSignedCertPEM(t, "dl.test")
	dlCert, err := tls.X509KeyPair([]byte(dlCertPEM), []byte(dlKeyPEM))
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"utls", "h3"} {
		t.Run(mode, func(t *testing.T) {
			uploadResponded := make(chan struct{})
			uploadRespondedOnce := sync.OnceFunc(func() { close(uploadResponded) })

			upLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{upCert},
				NextProtos:   []string{"h2"},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = upLn.Close() })
			upSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				_, _ = io.WriteString(w, "ok")
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				uploadRespondedOnce()
			})}
			if err := http2.ConfigureServer(upSrv, &http2.Server{}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = upSrv.Close() })
			go func() { _ = upSrv.Serve(upLn) }()

			var dlAddr string
			var dlPort int
			var dlExtra string
			if mode == "utls" {
				dlLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
					Certificates: []tls.Certificate{dlCert},
					NextProtos:   []string{"h2"},
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = dlLn.Close() })
				go func() {
					for {
						c, err := dlLn.Accept()
						if err != nil {
							return
						}
						go func(c net.Conn) {
							defer c.Close()
							_ = c.(*tls.Conn).Handshake()
							_, _ = io.Copy(io.Discard, c)
						}(c)
					}
				}()
				dlAddr = dlLn.Addr().String()
				dlPort = dlLn.Addr().(*net.TCPAddr).Port
				dlExtra = fmt.Sprintf(`{"downloadSettings":{"address":"dl.test","port":%d,"network":"xhttp","xhttpSettings":{"path":"/dl"},"security":"tls","tlsSettings":{"serverName":"dl.test","fingerprint":"chrome","alpn":["h2"],"pinnedPeerCertSha256":%q}}}`, dlPort, wrongPin)
			} else {
				dlPort = pickLoopbackPort(t)
				wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
					"settings":{"clients":[{"id":%q}],"decryption":"none"},
					"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/dl"},"security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":[%q],"key":[%q]}]}}}],
					"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, dlPort, id, dlCertPEM, dlKeyPEM)
				dlSrv, err := xrayCore.StartInstance("json", []byte(wire))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = dlSrv.Close() })
				dlAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(dlPort))
				dlExtra = fmt.Sprintf(`{"downloadSettings":{"address":"dl.test","port":%d,"network":"xhttp","xhttpSettings":{"path":"/dl"},"security":"tls","tlsSettings":{"serverName":"dl.test","alpn":["h3"],"pinnedPeerCertSha256":%q}}}`, dlPort, wrongPin)
			}

			upPort := upLn.Addr().(*net.TCPAddr).Port
			var dlDials, dlOpen atomic.Int32
			link := fmt.Sprintf("vless://%s@entry.test:%d?type=xhttp&path=/xh&mode=stream-up&security=tls&alpn=h2&pcs=%s&extra=%s", id, upPort, upPin, dlExtra)
			dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
				ep := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}
				return func(ctx context.Context, network, addr string) (net.Conn, error) {
					return xraydialer.DialChecked(ctx, ep, network, addr, func(ctx context.Context, network, _ string) (net.Conn, error) {
						if target.Host == "dl.test" {
							raw, err := (&net.Dialer{}).DialContext(ctx, network, dlAddr)
							if err != nil {
								return nil, err
							}
							dlDials.Add(1)
							dlOpen.Add(1)
							return &trackedCloseConn{Conn: raw, onClose: func() { dlOpen.Add(-1) }}, nil
						}
						return (&net.Dialer{}).DialContext(ctx, network, upLn.Addr().String())
					})
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			release := sync.OnceFunc(dialer.Release)
			defer release()

			reqCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := dialer.Dial(reqCtx, "tcp", "127.0.0.1:80")
			if err == nil {
				_, _ = io.WriteString(conn, "trigger-upload\n")
				select {
				case <-uploadResponded:
				case <-time.After(3 * time.Second):
					t.Fatal("upload server did not respond")
				}
				if _, err := conn.Read(make([]byte, 16)); err == nil {
					t.Fatal("wrong download pin unexpectedly connected")
				}
				_ = conn.Close()
			}

			if mode == "h3" {
				release()
			} else {
				deadline := time.Now().Add(3 * time.Second)
				for dlOpen.Load() != 0 && time.Now().Before(deadline) {
					runtime.GC()
					time.Sleep(10 * time.Millisecond)
				}
			}
			if dlDials.Load() == 0 {
				t.Fatal("downloadSettings leg never dialed")
			}
			if dlOpen.Load() != 0 {
				t.Fatalf("%s downloadSettings leaked %d sockets after handshake failure (dials=%d)", mode, dlOpen.Load(), dlDials.Load())
			}
		})
	}
}

func TestXrayManagedXHTTPDiallerLeavingEarlyPreservesConnForNextFlow(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	echoAddr := startLineEchoServer(t)

	for _, alpn := range []string{"h2", "http/1.1"} {
		t.Run(alpn, func(t *testing.T) {
			certPEM, keyPEM := testSelfSignedCertPEM(t, "entry.test")
			cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(cert.Certificate[0])
			pin := hex.EncodeToString(sum[:])

			port := pickLoopbackPort(t)
			wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
				"settings":{"clients":[{"id":%q}],"decryption":"none"},
				"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/xh","mode":"packet-up"},"security":"tls","tlsSettings":{"alpn":[%q],"certificates":[{"certificate":[%q],"key":[%q]}]}}}],
				"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, port, id, alpn, certPEM, keyPEM)
			srv, err := xrayCore.StartInstance("json", []byte(wire))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })

			var dials, open atomic.Int32
			dialStarted := make(chan struct{})
			dialStartedOnce := sync.OnceFunc(func() { close(dialStarted) })
			releaseDial := make(chan struct{})
			extra := `{"xmux":{"maxConcurrency":"4"}}`
			link := fmt.Sprintf("vless://%s@entry.test:%d?type=xhttp&path=/xh&mode=packet-up&security=tls&alpn=%s&pcs=%s&extra=%s", id, port, alpn, pin, extra)
			dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
				ep := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}
				return func(ctx context.Context, network, addr string) (net.Conn, error) {
					return xraydialer.DialChecked(ctx, ep, network, addr, func(ctx context.Context, network, _ string) (net.Conn, error) {
						// Delay only the first dial so flow 1 cancels mid-dial while the transport keeps dialing for flow 2.
						if dials.Add(1) == 1 {
							dialStartedOnce()
							select {
							case <-releaseDial:
							case <-ctx.Done():
								return nil, ctx.Err()
							}
						}
						raw, err := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
						if err != nil {
							return nil, err
						}
						open.Add(1)
						return &trackedCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}, nil
					})
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			defer dialer.Release()

			// Flow 1 triggers the first dial, then cancels while the dial is in flight.
			ctx1, cancel1 := context.WithCancel(t.Context())
			flow1, err := dialer.Dial(ctx1, "tcp", echoAddr)
			if err != nil {
				t.Fatalf("flow1 dial: %v", err)
			}
			go func() {
				_, _ = io.WriteString(flow1, "f1-cancel\n")
			}()
			select {
			case <-dialStarted:
			case <-time.After(3 * time.Second):
				t.Fatal("first dial did not start")
			}
			cancel1()
			_ = flow1.Close()
			time.Sleep(30 * time.Millisecond)

			// Start flow 2 while the first dial is still running.
			ctx2, cancel2 := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel2()
			flow2Done := make(chan error, 1)
			go func() {
				flow2, err := dialer.Dial(ctx2, "tcp", echoAddr)
				if err != nil {
					flow2Done <- fmt.Errorf("flow2 dial: %w", err)
					return
				}
				defer flow2.Close()
				r2 := bufio.NewReader(flow2)
				if _, err := io.WriteString(flow2, "f2-ok\n"); err != nil {
					flow2Done <- fmt.Errorf("flow2 write: %w", err)
					return
				}
				if line, err := r2.ReadString('\n'); err != nil || line != "echo:f2-ok\n" {
					flow2Done <- fmt.Errorf("flow2 read = %q, %v", line, err)
					return
				}
				flow2Done <- nil
			}()
			if alpn == "h2" {
				time.Sleep(30 * time.Millisecond)
			}
			close(releaseDial)

			if err := <-flow2Done; err != nil {
				t.Fatal(err)
			}
			if alpn == "h2" && (dials.Load() != 1 || open.Load() != 1) {
				t.Fatalf("h2 early-cancel disrupted shared conn: dials=%d open=%d, want 1 and 1", dials.Load(), open.Load())
			}
			if open.Load() == 0 {
				t.Fatalf("%s connection was closed after flow1 left early", alpn)
			}
		})
	}
}
