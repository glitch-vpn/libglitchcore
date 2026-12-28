//go:build integration && !no_mihomo

package smoke

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/listener/inbound"
	xproxy "golang.org/x/net/proxy"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

func socksLinkTo(host string, port int) string {
	return "socks://" + base64Login(testProtocolPassword) + "@" + host + ":" + strconv.Itoa(port) + "#Relay"
}

type managedRelayReply struct {
	owntraffic.Result
	Lease *linkrelay.Info `json:"lease"`
}

func managedRelayCommand(t *testing.T, command string, policy *owntraffic.Policy) managedRelayReply {
	t.Helper()
	request, err := json.Marshal(map[string]any{"mode": "ownTraffic", "version": 1, "command": command, "policy": policy})
	if err != nil {
		t.Fatal(err)
	}
	wire, handled := core.OwnTrafficCommand(request)
	var reply managedRelayReply
	if !handled || json.Unmarshal([]byte(wire), &reply) != nil {
		t.Fatal("managed relay command was not handled")
	}
	return reply
}

func nextOwnTrafficRevision() uint64 {
	_, _, state := core.CurrentOwnTraffic()
	return state.Revision + 1
}

func TestSmoke_OwnTrafficServerRelayKeepsOriginIdentity(t *testing.T) {
	core.Initialize()
	events := captureEvents(t)
	const host = "origin.example.com"
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.TLS.ServerName != host || req.Host != host+":443" {
			t.Error("origin identity changed")
		}
		_, _ = io.WriteString(w, "fixture")
	}))
	defer origin.Close()
	port := freePort(t)
	in, err := inbound.NewSocks(&inbound.SocksOption{BaseOption: inboundOn("own-traffic", port), Users: proxyUsers()})
	if err != nil {
		t.Fatal(err)
	}
	firstHop := listenInboundTo(t, in, origin.Listener.Addr().String())
	anchorIP := netip.MustParseAddr("3000::1")
	originIP := netip.MustParseAddr("3000::2")
	var bootQueries, serviceQueries atomic.Int32
	var down atomic.Bool
	lookup := func(host string, ip netip.Addr, calls *atomic.Int32) owntraffic.Lookup {
		return func(_ context.Context, got string, family owntraffic.Family) (owntraffic.Answers, error) {
			if got != host && got != "wrong.test" {
				t.Errorf("DNS name = %q, expected %q", got, host)
			}
			calls.Add(1)
			if family == owntraffic.IPv4 {
				return owntraffic.Answers{}, owntraffic.Destination
			}
			return owntraffic.Answers{Addresses: []netip.Addr{ip}}, nil
		}
	}
	core.RegisterOwnTrafficBackend(owntraffic.Backend{
		CandidateHost: func(owntraffic.Candidate) (string, error) { return "anchor.test", nil },
		Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{ID: "fixture-network", Lookup: lookup("anchor.test", anchorIP, &bootQueries),
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					if address != netip.AddrPortFrom(anchorIP, uint16(port)).String() {
						t.Errorf("physical dial = %s", address)
					}
					return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				}}, nil
		},
		Server: func(_ context.Context, _ *owntraffic.Session, _ owntraffic.Policy, _ owntraffic.Candidate, physical owntraffic.Path, anchor owntraffic.Endpoint) (owntraffic.Path, error) {
			if anchor.Name != "anchor.test" || len(anchor.Addresses) != 1 || anchor.Addresses[0] != anchorIP {
				return owntraffic.Path{}, owntraffic.AddressRejected
			}
			dialer, err := xproxy.SOCKS5("tcp", netip.AddrPortFrom(anchor.Addresses[0], uint16(port)).String(),
				&xproxy.Auth{User: testProxyUser, Password: testProtocolPassword}, routedFixtureDialer{physical.Dial})
			if err != nil {
				return owntraffic.Path{}, err
			}
			return owntraffic.Path{ID: "fixture-server", Lookup: lookup(host, originIP, &serviceQueries),
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					if down.Load() {
						return nil, owntraffic.Unavailable
					}
					if address != "[3000::2]:443" {
						t.Errorf("server dial = %s", address)
					}
					return dialer.(xproxy.ContextDialer).DialContext(ctx, network, address)
				}}, nil
		},
	})
	defer core.RegisterOwnTrafficBackend(owntraffic.Backend{})
	policy := owntraffic.Policy{Version: 1, Revision: nextOwnTrafficRevision(), Scope: "fixture", Kind: owntraffic.Server, SystemDNS: true,
		Candidates: []owntraffic.Candidate{{Engine: "mihomo", Link: socksLinkTo("anchor.test", port)}}}
	opened := managedRelayCommand(t, "open", &policy)
	if opened.Lease == nil || opened.Phase != owntraffic.Waiting || core.ActiveEngineID() != "" {
		t.Fatalf("managed no-TUN relay opened in phase %s with reason %s", opened.Phase, opened.Reason)
	}
	defer linkrelay.Close(opened.Lease.ID)
	dialer, err := xproxy.SOCKS5("tcp", relayAddress(*opened.Lease), &xproxy.Auth{User: opened.Lease.User, Password: opened.Lease.Password}, xproxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(origin.Certificate())
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: dialer.(xproxy.ContextDialer).DialContext, TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true,
	}}
	for range 2 {
		resp, err := client.Get("https://" + host + ":443/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if bootQueries.Load() != 2 || serviceQueries.Load() != 2 || firstHop.reached(443) != 2 {
		t.Fatalf("bootstrap queries=%d, service queries=%d, relayed dials=%d", bootQueries.Load(), serviceQueries.Load(), firstHop.reached(443))
	}
	if _, err := client.Get("https://wrong.test:443/"); err == nil {
		t.Fatal("origin certificate accepted the wrong TLS name")
	} else {
		var mismatch *tls.CertificateVerificationError
		if !errors.As(err, &mismatch) {
			t.Fatalf("origin failure = %v", err)
		}
	}
	if state := managedRelayCommand(t, "status", nil); state.Phase != owntraffic.Ready {
		t.Fatalf("origin TLS error changed the path to %s", state.Phase)
	}
	events.waitForNew(t, core.OwnTrafficEvent, 1, time.Second)
	seen := len(events.all(core.OwnTrafficEvent))
	down.Store(true)
	if _, err := client.Get("https://" + host + ":443/"); err == nil {
		t.Fatal("lost path unexpectedly carried the request")
	}
	if state := managedRelayCommand(t, "status", nil); state.Reason != owntraffic.Unavailable {
		t.Fatalf("lost path reason = %s", state.Reason)
	}
	if !events.waitForNew(t, core.OwnTrafficEvent, seen, time.Second) {
		t.Fatal("missing status event for lost path")
	}
	wire, _ := events.last(core.OwnTrafficEvent)
	var state owntraffic.Result
	if err := owntraffic.DecodeStrict([]byte(wire), &state); err != nil || state.Revision != policy.Revision ||
		state.Generation != opened.Generation || state.Phase != owntraffic.Waiting || state.Reason != owntraffic.Unavailable {
		t.Fatal("unexpected status event for lost path")
	}
}

type routedFixtureDialer struct{ dial owntraffic.Dial }

func (d routedFixtureDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dial(ctx, network, address)
}

func (d routedFixtureDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func openRelay(t *testing.T, engine, link string) linkrelay.Info {
	t.Helper()
	info, err := linkrelay.Open(context.Background(), linkrelay.Request{Link: link, Engine: engine, IdleSec: 60}, nil)
	if err != nil {
		t.Fatalf("open relay on %q: %v", engine, err)
	}
	t.Cleanup(func() { linkrelay.Close(info.ID) })
	return info
}

func relayAddress(info linkrelay.Info) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(info.Port))
}

func fetchThroughRelay(info linkrelay.Info, url string) (string, error) {
	body, err := socksGet(relayAddress(info), &xproxy.Auth{User: info.User, Password: info.Password}, url)
	return string(body), err
}

// The server is named once by its address and once by a name the dial resolves,
// since a relay resolves a name at each dial and not when it opens.
func TestSmoke_LinkRelayFetchesThroughTheLinksServer(t *testing.T) {
	for _, engine := range smokeEngines {
		for _, host := range []string{"127.0.0.1", "localhost"} {
			t.Run(engine+"/"+host, func(t *testing.T) {
				server, port := startSocksServer(t)
				echo := echoBody(t, "198.51.100.61")
				echoPort := echo.Listener.Addr().(*net.TCPAddr).Port

				info := openRelay(t, engine, socksLinkTo(host, port))
				if info.Engine != engine {
					t.Errorf("relay engine = %q, want %q", info.Engine, engine)
				}
				body, err := fetchThroughRelay(info, echo.URL)
				if err != nil || body != "198.51.100.61" {
					t.Fatalf("fetch = %q, %v", body, err)
				}
				if server.reached(echoPort) == 0 {
					t.Error("the fetch did not pass through the link's server")
				}

				anonymous, err := xproxy.SOCKS5("tcp", relayAddress(info), nil, xproxy.Direct)
				if err != nil {
					t.Fatal(err)
				}
				if conn, err := anonymous.Dial("tcp", echo.Listener.Addr().String()); err == nil {
					conn.Close()
					t.Error("a client without the login was carried")
				}
			})
		}
	}
}
