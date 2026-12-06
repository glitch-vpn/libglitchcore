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
	wire := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[
		{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"}},
		{"listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"method":"chacha20-ietf-poly1305","password":%q,"network":"tcp,udp"}}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, vlessPort, id, ssPort, password)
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

func TestXrayManagedRecursionIgnoresDroppedCarrier(t *testing.T) {
	enableTestManagedSockets(t)
	const link = "vless://01234567-89ab-cdef-0123-456789abcdef@entry.test:443"
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	session := owntraffic.NewSession()
	defer session.Close()
	peer, client := net.Pipe()
	defer peer.Close()
	route := ownTrafficRoute{
		session: session,
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.PhysicalDirect},
		backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{
				ID: "underlay", ResolverID: "fixture",
				Lookup: func(_ context.Context, _ string, family owntraffic.Family) (owntraffic.Answers, error) {
					if family == owntraffic.IPv4 {
						return owntraffic.Answers{Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, nil
					}
					return owntraffic.Answers{}, owntraffic.Destination
				},
				Dial: func(context.Context, string, string) (net.Conn, error) { return client, nil },
			}, nil
		}},
	}
	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return route })
	if err != nil {
		t.Fatal(err)
	}
	defer managed.release()
	inst := &xrayCore.Instance{}
	managed.instance.Store(inst)
	opts := &internet.SocketConfig{Interface: res.Config.OutboundConfigs[0].StreamSetting.SocketSettings.Interface}
	dest := xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443)
	if _, err := internet.DialSystem(t.Context(), dest, opts); err != nil {
		t.Fatalf("initial carrier: %v", err)
	}
	var guard resolvingGuard
	defer unregisterActiveOutboundGuards(&guard)
	registerActiveOutboundGuard(session, inst, xrayconfig.OutboundTag, "entry.test", &guard)
	conn, err := internet.DialSystem(t.Context(), dest, opts)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, owntraffic.Unavailable) || !guard.recursed.Load() {
		t.Fatalf("recursive dial = %v, guard aborted = %t", err, guard.recursed.Load())
	}
}
