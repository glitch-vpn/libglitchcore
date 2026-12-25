//go:build !no_xray

package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

func TestXrayManagedRawCarriersSurviveQuietTarget(t *testing.T) {
	enableTestManagedSockets(t)
	budget := shortXraySocketSetupBudget(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	const password = "fixture"
	seen := make(chan string, 2)
	reply := make(chan struct{})
	releaseReply := sync.OnceFunc(func() { close(reply) })
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.URL.Path
		<-reply
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	defer origin.Close()

	vlessPort, ssPort := pickLoopbackPort(t), pickLoopbackPort(t)
	wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[
		{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"}},
		{"listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"method":"chacha20-ietf-poly1305","password":%q,"network":"tcp,udp"}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, vlessPort, id, ssPort, password)
	server, err := xrayCore.StartInstance("json", []byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	clients := make(map[string]*http.Client)
	for name, link := range map[string]string{
		"/vless": fmt.Sprintf("vless://%s@127.0.0.1:%d", id, vlessPort),
		"/ss":    fmt.Sprintf("ss://chacha20-ietf-poly1305:%s@127.0.0.1:%d", password, ssPort),
	} {
		dialer, err := pinger.OpenXrayManagedDialer(link, func(xrayconfig.ServerDialTarget) owntraffic.Dial {
			return (&net.Dialer{}).DialContext
		})
		if err != nil {
			t.Fatal(err)
		}
		defer dialer.Release()
		tr := &http.Transport{DialContext: dialer.Dial, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		clients[name] = &http.Client{Transport: tr, Timeout: budget + 10*time.Second}
	}

	defer releaseReply()
	done := make(chan error, len(clients))
	for path, client := range clients {
		go func() {
			response, err := client.Get(origin.URL + path)
			if err != nil {
				done <- fmt.Errorf("%s: %w", path, err)
				return
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err == nil && string(body) != path {
				err = fmt.Errorf("%s: unexpected reply %q", path, body)
			}
			done <- err
		}()
	}
	timeout := time.After(4 * time.Second)
	for range clients {
		select {
		case <-seen:
		case err := <-done:
			t.Fatalf("request ended before the target responded: %v", err)
		case <-timeout:
			t.Fatal("quiet target did not receive both requests")
		}
	}
	select {
	case err := <-done:
		t.Fatalf("request ended during target silence: %v", err)
	case <-time.After(budget + 100*time.Millisecond):
	}
	releaseReply()
	for range clients {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func shortXraySocketSetupBudget(t *testing.T) time.Duration {
	t.Helper()
	const budget = 600 * time.Millisecond
	t.Cleanup(testsupport.SetSocketSetupBudget(budget))
	return budget
}

func TestXrayManagedActiveServerSocketAttribution(t *testing.T) {
	enableTestManagedSockets(t)
	for _, tc := range []struct {
		name        string
		concurrency int
		resolverDNS bool
		cold        bool
	}{
		{name: "cold_carrier_waiting_for_its_resolver", concurrency: 8, cold: true},
		{name: "recursive_socket_with_live_carrier", concurrency: 1},
		{name: "live_carrier_lookup_and_unrelated_socket", concurrency: 8},
		{name: "active_server_dial_and_unrelated_socket", concurrency: 8, resolverDNS: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testXrayManagedActiveServerSocketAttribution(t, tc.concurrency, tc.resolverDNS, tc.cold)
		})
	}
}

func testXrayManagedActiveServerSocketAttribution(t *testing.T, concurrency int, resolverDNS, cold bool) {
	t.Helper()
	t.Cleanup(func() {
		xraydialer.ForgetGeoLists()
		registerCoreLogHandler()
	})
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	const host = "entry.test"
	port := startLocalVMessServer(t, id, "")
	link := fmt.Sprintf("vmess://%s@%s:%d", id, host, port)
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	if err := xrayconfig.ApplyMux(res.Config, res.OutboundTags, res.VisionTags, concurrency, 0); err != nil {
		t.Fatal(err)
	}
	session := owntraffic.NewSession()
	defer session.Close()

	holdStarted := make(chan struct{})
	lookupStarted := make(chan struct{})
	lookupFinished := make(chan error, 1)
	releaseHold := make(chan struct{})
	releaseLookup := make(chan struct{})
	finishHold := sync.OnceFunc(func() { close(releaseHold) })
	finishLookup := sync.OnceFunc(func() { close(releaseLookup) })
	var lookupRequests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hold":
			close(holdStarted)
			<-releaseHold
		case "/resolve":
			if lookupRequests.Add(1) == 1 {
				close(lookupStarted)
			}
			<-releaseLookup
		}
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	defer origin.Close()
	defer finishHold()
	defer finishLookup()

	var inst *xrayCore.Instance
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return xraydialer.DialManagedTCP(ctx, inst, xrayconfig.OutboundTag, addr)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	request := func(ctx context.Context, path string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL+path, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err == nil && string(body) != path {
			return fmt.Errorf("reply for %s = %q", path, body)
		}
		return err
	}
	checkedIP := netip.IPv6Loopback()
	answer := func(family owntraffic.Family) (owntraffic.Answers, error) {
		if family == owntraffic.IPv6 {
			return owntraffic.Answers{Addresses: []netip.Addr{checkedIP}}, nil
		}
		return owntraffic.Answers{}, owntraffic.Destination
	}
	type followerKey struct{}
	followerStarted := make(chan struct{})
	var active atomic.Bool
	var physicalDials, resolverDials atomic.Int32
	route := ownTrafficRoute{
		session: session,
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.PhysicalDirect},
		backend: owntraffic.Backend{
			Physical: func(ctx context.Context) (owntraffic.Path, error) {
				if ctx.Value(followerKey{}) != nil {
					close(followerStarted)
				}
				return owntraffic.Path{
					ID: "underlay", ResolverID: "fixture",
					Lookup: func(_ context.Context, _ string, family owntraffic.Family) (owntraffic.Answers, error) {
						return answer(family)
					},
					Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
						if addr != fmt.Sprintf("[%s]:%d", checkedIP, port) {
							return nil, owntraffic.AddressRejected
						}
						physicalDials.Add(1)
						return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", port))
					},
				}, nil
			},
			ActiveServer: func(context.Context, owntraffic.Policy) (owntraffic.Path, bool) {
				return owntraffic.Path{
					ID: "active", ResolverID: "active",
					Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
						if resolverDNS {
							if resolverDials.Add(1) != 1 {
								return nil, owntraffic.Identity
							}
							if err := request(ctx, "/resolve"); err != nil {
								return nil, err
							}
							// Distinguish the resolver's result from a lookup canceled by a second socket.
							return nil, owntraffic.Identity
						}
						return xraydialer.DialManagedTCP(ctx, inst, xrayconfig.OutboundTag, addr)
					},
					Lookup: func(ctx context.Context, _ string, family owntraffic.Family) (owntraffic.Answers, error) {
						if family == owntraffic.IPv6 {
							err := request(ctx, "/resolve")
							if cold {
								select {
								case lookupFinished <- err:
								default:
								}
							}
							if err != nil {
								return owntraffic.Answers{}, err
							}
						}
						return answer(family)
					},
				}, true
			},
		},
	}
	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute {
		r := route
		if active.Load() {
			r.policy.Kind = owntraffic.Server
			r.policy.Candidates = []owntraffic.Candidate{{Engine: "xray", Link: link}}
			if resolverDNS {
				r.policy.DNS = &owntraffic.DNS{Transport: "dot", Address: "[3000::53]:853", TLSName: "resolver.test"}
			}
		}
		return r
	})
	if err != nil {
		t.Fatal(err)
	}
	defer managed.release()
	built, err := res.Config.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err = xraydialer.NewProbe(built, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	if err := managed.attach(inst); err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if cold {
		active.Store(true)
		result := make(chan error, 1)
		go func() { result <- request(ctx, "/hold") }()
		select {
		case err := <-lookupFinished:
			if err == nil || physicalDials.Load() != 0 {
				t.Fatalf("cold recursive lookup = %v, physical dials = %d", err, physicalDials.Load())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("lookup waited for the carrier that needed its answer")
		}
		cancel()
		if err := <-result; err == nil {
			t.Fatal("request succeeded through the cold recursive carrier")
		}
		return
	}
	held := make(chan error, 1)
	go func() { held <- request(ctx, "/hold") }()
	select {
	case <-holdStarted:
	case err := <-held:
		t.Fatalf("warm mux request: %v", err)
	case <-ctx.Done():
		t.Fatal("warm mux request did not reach the origin")
	}
	active.Store(true)

	opts := &internet.SocketConfig{Interface: res.Config.OutboundConfigs[0].StreamSetting.SocketSettings.Interface}
	dest := xrayNet.TCPDestination(xrayNet.ParseAddress(host), xrayNet.Port(port))
	dial := func(ctx context.Context) error {
		conn, err := internet.DialSystem(ctx, dest, opts)
		if conn != nil {
			_ = conn.Close()
		}
		return err
	}
	leader := make(chan error, 1)
	go func() { leader <- dial(ctx) }()
	if concurrency == 1 {
		select {
		case err := <-leader:
			if !errors.Is(err, owntraffic.Unavailable) || physicalDials.Load() != 1 {
				t.Fatalf("recursive dial = %v, physical dials = %d; want Unavailable without a second physical dial", err, physicalDials.Load())
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("full mux carrier made the recursive lookup wait for itself")
		}
	} else {
		select {
		case <-lookupStarted:
		case err := <-leader:
			t.Fatalf("lookup did not reuse the mux carrier: %v", err)
		case <-ctx.Done():
			t.Fatal("lookup did not reach the origin over the mux carrier")
		}
		if got := physicalDials.Load(); got != 1 {
			t.Fatalf("lookup opened a second carrier; physical dials = %d", got)
		}
		follower := make(chan error, 1)
		go func() { follower <- dial(context.WithValue(ctx, followerKey{}, true)) }()
		select {
		case <-followerStarted:
		case err := <-follower:
			t.Fatalf("unrelated socket aborted an active lookup: %v", err)
		case <-ctx.Done():
			t.Fatal("unrelated socket did not reach endpoint resolution")
		}
		finishLookup()
		var wantErr error
		wantDials := int32(3)
		if resolverDNS {
			wantErr, wantDials = owntraffic.Identity, 1
		}
		if err := <-leader; !errors.Is(err, wantErr) {
			t.Fatalf("lookup leader = %v, want %v", err, wantErr)
		}
		if err := <-follower; !errors.Is(err, wantErr) {
			t.Fatalf("lookup follower = %v, want %v", err, wantErr)
		}
		if got := physicalDials.Load(); got != wantDials {
			t.Fatalf("physical dials = %d, want %d", got, wantDials)
		}
		if got := lookupRequests.Load(); got != 1 {
			t.Fatalf("requests over the mux carrier = %d, want one shared lookup", got)
		}
	}
	finishHold()
	if err := <-held; err != nil {
		t.Fatalf("existing mux flow failed: %v", err)
	}
}
