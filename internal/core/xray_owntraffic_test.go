//go:build !no_xray

package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
	xrayCore "github.com/xtls/xray-core/core"
)

// Install xray's global dialer before test goroutines can use it.
func init() {
	xraydialer.InstallManagedDialer()
}

func enableTestManagedSockets(t *testing.T) {
	t.Helper()
	t.Cleanup(testsupport.EnableManagedSockets())
}

func TestManagedSocketsDisabledByDefaultInCoreTestBinary(t *testing.T) {
	ctx, finish := xraydialer.TrackFlow(t.Context())
	defer finish()
	if ctx != t.Context() {
		t.Fatal("managed sockets were active outside their test")
	}
}

func TestXrayManagedFirstHopRedialsUnderTheCurrentGeneration(t *testing.T) {
	first := netip.MustParseAddr("3000::1")
	second := netip.MustParseAddr("3000::2")
	target := xrayconfig.ServerDialTarget{Link: "vmess://fixture", Host: "entry.test"}
	var lookups atomic.Int32
	dials := make(chan string, 3)
	route := ownTrafficRoute{session: owntraffic.NewSession(), policy: owntraffic.Policy{
		Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.Server, SystemDNS: true,
		Candidates: []owntraffic.Candidate{{Engine: "xray", Link: target.Link}},
	}}
	defer route.session.Close()
	answer := first
	route.backend.Physical = func(context.Context) (owntraffic.Path, error) {
		return owntraffic.Path{ID: "underlay", ResolverID: "system",
			Lookup: func(_ context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
				lookups.Add(1)
				if name != target.Host {
					t.Errorf("physical DNS asked for %q", name)
				}
				if family != owntraffic.IPv6 {
					return owntraffic.Answers{}, owntraffic.Destination
				}
				return owntraffic.Answers{Addresses: []netip.Addr{answer}}, nil
			},
			Dial: func(_ context.Context, _ string, addr string) (net.Conn, error) {
				dials <- addr
				local, remote := net.Pipe()
				remote.Close()
				return local, nil
			},
		}, nil
	}
	check := func(want netip.Addr, count int32) {
		t.Helper()
		conn, err := route.dialXrayServer(t.Context(), target, "tcp", "entry.test:443", owntraffic.Path{})
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if dialed := <-dials; dialed != netip.AddrPortFrom(want, 443).String() || lookups.Load() != count {
			t.Fatalf("dial = %q, total queries = %d", dialed, lookups.Load())
		}
	}
	check(first, 2)
	check(first, 2)
	route.session.Close()
	if _, err := route.dialXrayServer(t.Context(), target, "tcp", "entry.test:443", owntraffic.Path{}); !errors.Is(err, owntraffic.Stale) {
		t.Fatalf("retired generation error = %v", err)
	}
	answer = second
	route.session = owntraffic.NewSession()
	defer route.session.Close()
	check(second, 4)
}

func TestXrayManagedGenerationRetirementKeepsEstablishedSockets(t *testing.T) {
	session := owntraffic.NewSession()
	defer session.Close()
	local, peer := net.Pipe()
	defer peer.Close()
	var establishedReleased atomic.Bool
	inflightStarted := make(chan struct{})
	var lookups atomic.Int32
	route := ownTrafficRoute{
		session: session,
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.PhysicalDirect},
		backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
			var usedForDial atomic.Bool
			return owntraffic.Path{
				ID: "underlay", ResolverID: "system",
				Lookup: func(ctx context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
					if name == "pending.test" {
						if lookups.Add(1) == 1 {
							close(inflightStarted)
						}
						<-ctx.Done()
						return owntraffic.Answers{}, ctx.Err()
					}
					if family != owntraffic.IPv6 {
						return owntraffic.Answers{}, owntraffic.Destination
					}
					return owntraffic.Answers{Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}, nil
				},
				Release: func() {
					if usedForDial.Load() {
						establishedReleased.Store(true)
					}
				},
				Dial: func(context.Context, string, string) (net.Conn, error) {
					usedForDial.Store(true)
					return local, nil
				},
			}, nil
		}},
	}
	target := xrayconfig.ServerDialTarget{Link: "vmess://named", Host: "entry.test"}
	conn, err := route.dialXrayServer(t.Context(), target, "tcp", "entry.test:443", owntraffic.Path{})
	if err != nil {
		t.Fatal(err)
	}
	pendingErr := make(chan error, 1)
	go func() {
		_, err := route.dialXrayServer(t.Context(), xrayconfig.ServerDialTarget{Link: "vmess://pending", Host: "pending.test"}, "tcp", "pending.test:443", owntraffic.Path{})
		pendingErr <- err
	}()
	select {
	case <-inflightStarted:
	case <-time.After(time.Second):
		t.Fatal("in-flight lookup did not start")
	}

	session.Close()

	select {
	case err := <-pendingErr:
		if !errors.Is(err, owntraffic.Stale) {
			t.Fatalf("in-flight dial after retirement = %v, want Stale", err)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight dial survived generation retirement")
	}
	if _, err := route.dialXrayServer(t.Context(), target, "tcp", "entry.test:443", owntraffic.Path{}); !errors.Is(err, owntraffic.Stale) {
		t.Fatalf("later redial on retired generation = %v, want Stale", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("ok"))
		done <- err
	}()
	buf := make([]byte, 2)
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(peer, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("established socket broke on generation retirement: %q, %v", buf, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write to established socket failed: %v", err)
	}
	if establishedReleased.Load() {
		t.Fatal("generation retirement released an established socket's underlay")
	}
	conn.Close()
	if !establishedReleased.Load() {
		t.Fatal("closing established socket did not release underlay")
	}
}

func TestXrayChainPrefersAnotherCheckedAddressAfterLazyFailure(t *testing.T) {
	session := owntraffic.NewSession()
	defer session.Close()
	var order chainAddressOrder
	first, second := netip.MustParseAddr("3000::12"), netip.MustParseAddr("3000::13")
	endpoint := owntraffic.Endpoint{Addresses: []netip.Addr{first, second}}
	local, remote := net.Pipe()
	defer local.Close()
	remote.Close()
	conn := &chainConn{Conn: local, failed: func() { order.failed(session, "[3000::12]:443") }}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if next := order.preferNext(session, endpoint); next.Addresses[0] != second || endpoint.Addresses[0] != first {
		t.Fatalf("retry order = %v; original = %v", next.Addresses, endpoint.Addresses)
	}
	newSession := owntraffic.NewSession()
	defer newSession.Close()
	if next := order.preferNext(newSession, endpoint); next.Addresses[0] != first {
		t.Fatalf("old generation influenced new dial order: %v", next.Addresses)
	}
}

func TestXrayManagedChainSendsNamedLaterHopToPreviousHopAsName(t *testing.T) {
	route := ownTrafficRoute{session: owntraffic.NewSession(), policy: owntraffic.Policy{
		Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.PhysicalDirect,
	}}
	defer route.session.Close()
	route.backend.Physical = func(context.Context) (owntraffic.Path, error) {
		t.Error("later hop reached the physical path")
		return owntraffic.Path{}, owntraffic.Unsupported
	}
	route.backend.ActiveServer = func(context.Context, owntraffic.Policy) (owntraffic.Path, bool) {
		t.Error("later hop queried ActiveServer instead of the previous hop")
		return owntraffic.Path{}, false
	}
	target := xrayconfig.ServerDialTarget{Link: "vmess://later", Host: "later.test", Via: "first"}
	var dialed []string
	via := owntraffic.Path{
		ID: "chain:1:first",
		Dial: func(_ context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, network+" "+addr)
			local, remote := net.Pipe()
			remote.Close()
			return local, nil
		},
	}

	// Works under Direct with no resolver configured, sending the domain name straight to the previous hop.
	for _, network := range []string{"tcp", "udp"} {
		conn, err := route.dialXrayServer(t.Context(), target, network, "later.test:443", via)
		if err != nil {
			t.Fatalf("named later hop (%s) under Direct with no resolver = %v", network, err)
		}
		conn.Close()
	}
	// Even with a DoH resolver configured, no DoH lookup is attempted; only the named hop is dialed.
	route.policy.DNS = &owntraffic.DNS{Transport: "doh", Address: "[3000::53]:443", TLSName: "resolver.test"}
	conn, err := route.dialXrayServer(t.Context(), target, "tcp", "LATER.TEST:443", via)
	if err != nil {
		t.Fatalf("named later hop with DoH configured = %v", err)
	}
	conn.Close()
	if len(dialed) != 3 || dialed[0] != "tcp later.test:443" || dialed[1] != "udp later.test:443" || dialed[2] != "tcp later.test:443" {
		t.Fatalf("previous hop dials = %v", dialed)
	}
	if _, err := route.dialXrayServer(t.Context(), target, "tcp", "other.test:443", via); !errors.Is(err, owntraffic.AddressRejected) {
		t.Fatalf("mismatched later hop host = %v, want AddressRejected", err)
	}
	if _, err := route.dialXrayServer(t.Context(), target, "tcp", "later.test:0", via); !errors.Is(err, owntraffic.AddressRejected) {
		t.Fatalf("zero port later hop = %v, want AddressRejected", err)
	}

	// Numeric later hop stays on DialChecked through the previous hop.
	numericTarget := xrayconfig.ServerDialTarget{Link: "vmess://numeric", Host: "3000::3", Via: "first"}
	conn, err = route.dialXrayServer(t.Context(), numericTarget, "tcp", "[3000::3]:443", via)
	if err != nil {
		t.Fatalf("numeric later hop = %v", err)
	}
	conn.Close()
	if dialed[len(dialed)-1] != "tcp [3000::3]:443" {
		t.Fatalf("numeric later hop dial = %v", dialed)
	}
	fakeTarget := xrayconfig.ServerDialTarget{Link: "vmess://fake", Host: "198.19.0.1", Via: "first"}
	if _, err := route.dialXrayServer(t.Context(), fakeTarget, "tcp", "198.19.0.1:443", via); !errors.Is(err, owntraffic.AddressRejected) {
		t.Fatalf("fake IP later hop = %v, want AddressRejected", err)
	}
}

func TestXrayManagedRedialRefreshesOnTheSameResolver(t *testing.T) {
	session := owntraffic.NewSession()
	defer session.Close()
	first, second := netip.MustParseAddr("3000::12"), netip.MustParseAddr("3000::13")
	var answers atomic.Int32
	released := make(chan struct{})
	path := owntraffic.Path{ID: "selected", ResolverID: "routed-dns",
		Dial: (&net.Dialer{}).DialContext, Release: func() { close(released) },
		Lookup: func(_ context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
			select {
			case <-released:
				t.Errorf("lookup of %q on a released path", name)
			default:
			}
			if name != "next.test" {
				t.Errorf("unexpected lookup of %q", name)
			}
			if family != owntraffic.IPv6 {
				return owntraffic.Answers{}, owntraffic.Destination
			}
			if answers.Add(1) == 1 {
				return owntraffic.Answers{Addresses: []netip.Addr{first}}, nil
			}
			return owntraffic.Answers{Addresses: []netip.Addr{second}}, nil
		},
	}
	var dials int
	route := ownTrafficRoute{session: session, policy: owntraffic.Policy{
		Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.Server,
		Candidates: []owntraffic.Candidate{{Engine: "xray", Link: "vmess://seed"}},
	}, backend: owntraffic.Backend{
		Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{ID: "underlay", Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
				dials++
				switch addr {
				case "[3000::12]:443":
					return nil, owntraffic.Unavailable
				case "[3000::13]:443":
					local, remote := net.Pipe()
					remote.Close()
					return local, nil
				default:
					t.Errorf("unexpected dial to %q", addr)
					return nil, owntraffic.AddressRejected
				}
			}}, nil
		},
		ActiveServer: func(context.Context, owntraffic.Policy) (owntraffic.Path, bool) {
			return path, true
		},
	}}
	target := xrayconfig.ServerDialTarget{Link: "vmess://next", Host: "next.test"}
	conn, err := route.dialXrayServer(t.Context(), target, "tcp", "next.test:443", owntraffic.Path{})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if dials != 2 || answers.Load() != 2 {
		t.Fatalf("dials=%d, answers=%d", dials, answers.Load())
	}
	awaitPathRelease(t, released)
}

// A cache fill holds the path it looks up on until its goroutine ends, which
// may be after the dial that started it has returned.
func awaitPathRelease(t *testing.T, released <-chan struct{}) {
	t.Helper()
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("the path was not released")
	}
}

func TestXrayManagedPingsDoNotFallBackWhileCapabilityIsDisabled(t *testing.T) {
	got := MeasurePings(pinger.Request{
		Engine: "xray", Links: []string{"socks5://never-resolve.test:8080"},
		OwnTraffic: []byte(`{"version":1,"revision":1,"scope":"test","kind":"unavailable","reason":"missingSelection"}`),
	})
	if len(got) != 1 || got[0].Alive || got[0].Error != string(owntraffic.Unsupported) {
		t.Fatalf("managed ping results = %+v", got)
	}
}

func TestPingRequestWithNullOwnTrafficTreatedAsAbsent(t *testing.T) {
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	port := startLocalVMessServer(t, id, "")
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer echo.Close()

	link := fmt.Sprintf("vmess://%s@127.0.0.1:%d", id, port)
	raw := fmt.Sprintf(`{"engine":"xray","links":[%q],"probeUrl":%q,"timeoutMs":5000,"ownTraffic": null }`, link, echo.URL)
	var req pinger.Request
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatal(err)
	}
	if req.HasOwnTraffic() {
		t.Fatalf("HasOwnTraffic() = true for %q, want false", string(req.OwnTraffic))
	}

	got := MeasurePings(req)
	if len(got) != 1 || !got[0].Alive || got[0].Error != "" {
		t.Fatalf("capability-off null ownTraffic ping = %+v", got)
	}

	prevEnabled := ownTrafficV1Enabled
	prevPartial := ownTrafficAllowPartialAdapters
	appTraffic.mu.Lock()
	prevBackend := appTraffic.backend
	appTraffic.mu.Unlock()
	t.Cleanup(func() {
		ownTrafficV1Enabled = prevEnabled
		ownTrafficAllowPartialAdapters = prevPartial
		RegisterOwnTrafficBackend(prevBackend)
	})
	ownTrafficV1Enabled = true
	ownTrafficAllowPartialAdapters = true
	RegisterOwnTrafficBackend(owntraffic.Backend{
		Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{ID: "underlay", Dial: (&net.Dialer{}).DialContext}, nil
		},
	})

	got = MeasurePings(req)
	if len(got) != 1 || !got[0].Alive || got[0].Error != "" {
		t.Fatalf("capability-on null ownTraffic ping = %+v", got)
	}
}

func pickLoopbackPort(t *testing.T) int {
	t.Helper()
	port, err := loopbackport.Pick()
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func startLocalVMessServer(t *testing.T, id, config string) int {
	t.Helper()
	if config == "" {
		config = `"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]`
	}
	port := pickLoopbackPort(t)
	wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vmess",
		"settings":{"clients":[{"id":%q}]}}],%s}`, port, id, config)
	inst, err := xrayCore.StartInstance("json", []byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return port
}

func TestXrayOwnTrafficCandidateVerifiesPathAndCarriesCheckedTraffic(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	port := startLocalVMessServer(t, id, "")
	deadPort := pickLoopbackPort(t)

	tlsResolver := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsResolver.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tlsResolver.Certificate())

	prevVerify := verifyXrayOwnTrafficPath
	verifyXrayOwnTrafficPath = func(ctx context.Context, resolver owntraffic.DNS, dial owntraffic.Dial) error {
		raw, err := dial(ctx, "tcp", tlsResolver.Listener.Addr().String())
		if err != nil {
			return err
		}
		defer raw.Close()
		secured := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: resolver.TLSName})
		return secured.HandshakeContext(ctx)
	}
	t.Cleanup(func() { verifyXrayOwnTrafficPath = prevVerify })

	session := owntraffic.NewSession()
	defer session.Close()
	firstIP := netip.MustParseAddr("3000::12")
	secondIP := netip.MustParseAddr("3000::13")
	dns := &owntraffic.DNS{Transport: "doh", Address: "[3000::53]:443", TLSName: "example.com"}

	liveLink := fmt.Sprintf("vmess://%s@entry.test:%d", id, port)
	deadLink := fmt.Sprintf("vmess://%s@entry.test:%d", id, deadPort)
	physicalFor := func(targetPort int, wantIP netip.Addr) owntraffic.Path {
		return owntraffic.Path{
			ID: "underlay",
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != netip.AddrPortFrom(wantIP, uint16(targetPort)).String() {
					return nil, owntraffic.AddressRejected
				}
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(targetPort)))
			},
		}
	}

	noDNS := owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.Server}
	if _, err := openXrayOwnTrafficCandidate(t.Context(), session, noDNS, owntraffic.Candidate{Engine: "xray", Link: liveLink}, physicalFor(port, firstIP), owntraffic.Endpoint{Name: "entry.test", Addresses: []netip.Addr{firstIP}}); !errors.Is(err, owntraffic.NoEligibleRoute) {
		t.Fatalf("missing DNS = %v, want NoEligibleRoute", err)
	}

	policy := owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.Server, DNS: dns}
	if _, err := openXrayOwnTrafficCandidate(t.Context(), session, policy, owntraffic.Candidate{Engine: "xray", Link: deadLink}, physicalFor(deadPort, firstIP), owntraffic.Endpoint{Name: "entry.test", Addresses: []netip.Addr{firstIP}}); !errors.Is(err, owntraffic.Unavailable) {
		t.Fatalf("dead candidate = %v, want Unavailable", err)
	}

	p1, err := openXrayOwnTrafficCandidate(t.Context(), session, policy, owntraffic.Candidate{Engine: "xray", Link: liveLink}, physicalFor(port, firstIP), owntraffic.Endpoint{Name: "entry.test", Addresses: []netip.Addr{firstIP}})
	if err != nil {
		t.Fatal(err)
	}
	defer p1.Release()
	if _, err := p1.Dial(t.Context(), "udp", "127.0.0.1:53"); !errors.Is(err, owntraffic.Unsupported) {
		t.Fatalf("udp through candidate = %v, want Unsupported", err)
	}
	if _, err := p1.Dial(t.Context(), "tcp", "origin.test:443"); !errors.Is(err, owntraffic.AddressRejected) {
		t.Fatalf("hostname through candidate = %v, want AddressRejected", err)
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "via-candidate")
	}))
	defer origin.Close()
	tr := &http.Transport{DialContext: p1.Dial, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "via-candidate" {
		t.Fatalf("candidate body = %q, %v", body, err)
	}

	p2, err := openXrayOwnTrafficCandidate(t.Context(), session, policy, owntraffic.Candidate{Engine: "xray", Link: liveLink}, physicalFor(port, secondIP), owntraffic.Endpoint{Name: "entry.test", Addresses: []netip.Addr{secondIP}})
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Release()
	if p1.ID != p2.ID {
		t.Fatalf("IP rotation changed Path.ID: %q vs %q", p1.ID, p2.ID)
	}

	session.Close()
	if _, err := p1.Dial(t.Context(), "tcp", origin.Listener.Addr().String()); !errors.Is(err, owntraffic.Stale) {
		t.Fatalf("dial after session close = %v, want Stale", err)
	}
}

func TestXrayOwnTrafficProbeUsesManagedRouteAndFailsFastWhenUnavailable(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	port := startLocalVMessServer(t, id, "")
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer echo.Close()

	session := owntraffic.NewSession()
	defer session.Close()
	unavailable := ownTrafficRoute{
		session: session,
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "probe", Kind: owntraffic.UnavailableWay, Reason: owntraffic.MissingSelection},
	}
	if _, err := openXrayOwnTrafficProbe(unavailable, fmt.Sprintf("vmess://%s@never.test:%d", id, port)); !errors.Is(err, owntraffic.MissingSelection) {
		t.Fatalf("unavailable probe = %v, want MissingSelection", err)
	}

	var dialed atomic.Int32
	checkedIP := netip.MustParseAddr("3000::12")
	route := ownTrafficRoute{
		session: session,
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "probe", Kind: owntraffic.PhysicalDirect},
		backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{
				ID: "underlay", ResolverID: "system",
				Lookup: func(_ context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
					if name != "entry.test" {
						t.Errorf("unexpected lookup %q", name)
					}
					if family != owntraffic.IPv6 {
						return owntraffic.Answers{}, owntraffic.Destination
					}
					return owntraffic.Answers{Addresses: []netip.Addr{checkedIP}}, nil
				},
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr != netip.AddrPortFrom(checkedIP, uint16(port)).String() {
						t.Errorf("probe dialed %q", addr)
						return nil, owntraffic.AddressRejected
					}
					dialed.Add(1)
					return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				},
			}, nil
		}},
	}
	link := fmt.Sprintf("vmess://%s@entry.test:%d", id, port)
	results := pinger.MeasureWithManagedLinks(pinger.Request{
		Engine: "xray", Links: []string{link}, ProbeURL: echo.URL, TimeoutMs: 5000,
		OwnTraffic: []byte(`{"version":1,"revision":1,"scope":"probe","kind":"physicalDirect"}`),
	}, func(_ context.Context, _ string, l string) (*pinger.Dialer, error) {
		return openXrayOwnTrafficProbe(route, l)
	})
	if len(results) != 1 || !results[0].Alive || dialed.Load() == 0 {
		t.Fatalf("managed probe = %+v, dialed = %d", results, dialed.Load())
	}
}

func TestXrayManagedDialFallsBackAcrossAddressesAndRejectsFakeAndUncheckedUDP(t *testing.T) {
	session := owntraffic.NewSession()
	defer session.Close()
	first := netip.MustParseAddr("3000::11")
	second := netip.MustParseAddr("3000::12")
	var attempts []string
	route := ownTrafficRoute{
		session: session,
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "multi", Kind: owntraffic.PhysicalDirect},
		backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{
				ID: "underlay", ResolverID: "system",
				Lookup: func(_ context.Context, _ string, family owntraffic.Family) (owntraffic.Answers, error) {
					if family == owntraffic.IPv4 {
						return owntraffic.Answers{}, owntraffic.Destination
					}
					return owntraffic.Answers{Addresses: []netip.Addr{first, second}}, nil
				},
				Dial: func(_ context.Context, _ string, addr string) (net.Conn, error) {
					attempts = append(attempts, addr)
					if addr == "[3000::11]:443" {
						return nil, owntraffic.Unavailable
					}
					local, remote := net.Pipe()
					remote.Close()
					return local, nil
				},
			}, nil
		}},
	}
	target := xrayconfig.ServerDialTarget{Link: "vmess://multi", Host: "entry.test"}
	conn, err := route.dialXrayServer(t.Context(), target, "tcp", "entry.test:443", owntraffic.Path{})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if len(attempts) != 2 || attempts[0] != "[3000::11]:443" || attempts[1] != "[3000::12]:443" {
		t.Fatalf("fallback attempts = %v", attempts)
	}
	if _, err := route.dialXrayServer(t.Context(), target, "udp", "[3000::12]:443", owntraffic.Path{}); !errors.Is(err, owntraffic.AddressRejected) {
		t.Fatalf("unchecked UDP IP for hostname target = %v, want AddressRejected", err)
	}
	fakeTarget := xrayconfig.ServerDialTarget{Link: "vmess://fake", Host: "198.19.0.1"}
	if _, err := route.dialXrayServer(t.Context(), fakeTarget, "tcp", "198.19.0.1:443", owntraffic.Path{}); !errors.Is(err, owntraffic.AddressRejected) {
		t.Fatalf("fake IP literal target = %v, want AddressRejected", err)
	}
}

func TestXrayManagedServerDialsAcceptPrivateLoopbackAndSharedAddresses(t *testing.T) {
	session := owntraffic.NewSession()
	defer session.Close()
	for i, raw := range []string{"127.0.0.1", "::1", "10.0.0.5", "192.168.1.5", "fd00::5", "100.64.1.2"} {
		ip := netip.MustParseAddr(raw)
		wantAddr := netip.AddrPortFrom(ip, 443).String()
		var dialed string
		route := ownTrafficRoute{
			session: session,
			policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "lan", Kind: owntraffic.PhysicalDirect},
			backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
				return owntraffic.Path{
					ID: "underlay", ResolverID: "system",
					Lookup: func(_ context.Context, _ string, family owntraffic.Family) (owntraffic.Answers, error) {
						if (family == owntraffic.IPv4) != ip.Is4() {
							return owntraffic.Answers{}, owntraffic.Destination
						}
						return owntraffic.Answers{Addresses: []netip.Addr{ip}}, nil
					},
					Dial: func(_ context.Context, _ string, addr string) (net.Conn, error) {
						dialed = addr
						local, remote := net.Pipe()
						remote.Close()
						return local, nil
					},
				}, nil
			}},
		}
		literalTarget := xrayconfig.ServerDialTarget{Link: "vmess://literal", Host: raw}
		conn, err := route.dialXrayServer(t.Context(), literalTarget, "tcp", wantAddr, owntraffic.Path{})
		if err != nil {
			t.Fatalf("literal %s: %v", raw, err)
		}
		conn.Close()
		if dialed != wantAddr {
			t.Fatalf("literal %s dialed %q, want %q", raw, dialed, wantAddr)
		}
		dialed = ""
		namedHost := "srv-" + strconv.Itoa(i) + ".test"
		namedTarget := xrayconfig.ServerDialTarget{Link: "vmess://named", Host: namedHost}
		conn, err = route.dialXrayServer(t.Context(), namedTarget, "tcp", namedHost+":443", owntraffic.Path{})
		if err != nil {
			t.Fatalf("named -> %s: %v", raw, err)
		}
		conn.Close()
		if dialed != wantAddr {
			t.Fatalf("named -> %s dialed %q, want %q", raw, dialed, wantAddr)
		}
	}
}

func TestXrayManagedLiteralServerDialsRegardlessOfUnavailablePolicy(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	port := startLocalVMessServer(t, id, "")
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer echo.Close()

	var dialed atomic.Int32
	physical := func(context.Context) (owntraffic.Path, error) {
		return owntraffic.Path{
			ID: "underlay",
			Lookup: func(context.Context, string, owntraffic.Family) (owntraffic.Answers, error) {
				t.Error("literal server triggered a DNS lookup")
				return owntraffic.Answers{}, owntraffic.Destination
			},
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialed.Add(1)
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		}, nil
	}
	session := owntraffic.NewSession()
	defer session.Close()
	unavailable := owntraffic.Policy{
		Version: 1, Revision: 1, Scope: "fixture",
		Kind: owntraffic.UnavailableWay, Reason: owntraffic.MissingSelection,
	}
	for _, route := range []ownTrafficRoute{
		{session: session, policy: unavailable, backend: owntraffic.Backend{Physical: physical}},
		{session: nil, policy: unavailable, backend: owntraffic.Backend{Physical: physical}},
	} {
		target := xrayconfig.ServerDialTarget{Link: fmt.Sprintf("vmess://%s@127.0.0.1:%d", id, port), Host: "127.0.0.1"}
		conn, err := route.dialXrayServer(t.Context(), target, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), owntraffic.Path{})
		if err != nil {
			t.Fatalf("literal dial under unavailable policy (session=%v): %v", route.session != nil, err)
		}
		conn.Close()
		named := xrayconfig.ServerDialTarget{Link: "vmess://named", Host: "blocked.test"}
		if _, err := route.dialXrayServer(t.Context(), named, "tcp", "blocked.test:443", owntraffic.Path{}); route.session != nil && !errors.Is(err, owntraffic.MissingSelection) {
			t.Fatalf("named dial under unavailable policy = %v, want MissingSelection", err)
		}
	}
	route := ownTrafficRoute{session: session, policy: unavailable, backend: owntraffic.Backend{Physical: physical}}
	results := pinger.MeasureWithManagedLinks(pinger.Request{
		Engine: "xray", Links: []string{fmt.Sprintf("vmess://%s@127.0.0.1:%d", id, port)},
		ProbeURL: echo.URL, TimeoutMs: 5000,
		OwnTraffic: []byte(`{"version":1,"revision":1,"scope":"fixture","kind":"unavailable","reason":"missingSelection"}`),
	}, func(_ context.Context, _ string, l string) (*pinger.Dialer, error) {
		return openXrayOwnTrafficProbe(route, l)
	})
	if len(results) != 1 || !results[0].Alive || dialed.Load() < 3 {
		t.Fatalf("literal probe under unavailable policy = %+v, dials = %d", results, dialed.Load())
	}
}

func TestXrayManagedCachedRedialDoesNotOpenOwnTrafficCarrier(t *testing.T) {
	session := owntraffic.NewSession()
	defer session.Close()
	firstIP := netip.MustParseAddr("3000::12")
	secondIP := netip.MustParseAddr("3000::13")
	var carrierOpens atomic.Int32
	var ownTrafficDown atomic.Bool
	var rejectFirstIP atomic.Bool
	var answer atomic.Value
	answer.Store(firstIP)
	var dialed []string
	carrierReleased := make(chan struct{}, 2)

	route := ownTrafficRoute{
		session: session,
		policy: owntraffic.Policy{
			Version: 1, Revision: 1, Scope: "vpn", Kind: owntraffic.Server,
			Candidates: []owntraffic.Candidate{
				{Engine: "xray", Link: "vmess://anchor1"},
				{Engine: "xray", Link: "vmess://anchor2"},
			},
		},
		backend: owntraffic.Backend{
			CandidateHost: func(owntraffic.Candidate) (string, error) { return "3000::90", nil },
			Physical: func(context.Context) (owntraffic.Path, error) {
				return owntraffic.Path{
					ID: "underlay",
					Dial: func(_ context.Context, _ string, addr string) (net.Conn, error) {
						dialed = append(dialed, addr)
						if rejectFirstIP.Load() && addr == "[3000::12]:443" {
							return nil, owntraffic.Unavailable
						}
						local, remote := net.Pipe()
						remote.Close()
						return local, nil
					},
				}, nil
			},
			Server: func(context.Context, *owntraffic.Session, owntraffic.Policy, owntraffic.Candidate, owntraffic.Path, owntraffic.Endpoint) (owntraffic.Path, error) {
				carrierOpens.Add(1)
				if ownTrafficDown.Load() {
					return owntraffic.Path{}, owntraffic.Unavailable
				}
				return owntraffic.Path{
					ID: "carrier", ResolverID: "doh",
					Dial:    (&net.Dialer{}).DialContext,
					Release: func() { carrierReleased <- struct{}{} },
					Lookup: func(_ context.Context, _ string, family owntraffic.Family) (owntraffic.Answers, error) {
						if family == owntraffic.IPv4 {
							return owntraffic.Answers{}, owntraffic.Destination
						}
						return owntraffic.Answers{Addresses: []netip.Addr{answer.Load().(netip.Addr)}, TTLKnown: true, TTL: time.Minute}, nil
					},
				}, nil
			},
		},
	}

	target := xrayconfig.ServerDialTarget{Link: "vmess://vpn", Host: "vpn.test"}
	conn, err := route.dialXrayServer(t.Context(), target, "tcp", "vpn.test:443", owntraffic.Path{})
	if err != nil {
		t.Fatalf("first dial = %v", err)
	}
	conn.Close()
	if carrierOpens.Load() != 1 {
		t.Fatalf("first dial carrier opens = %d, want 1", carrierOpens.Load())
	}

	ownTrafficDown.Store(true)
	conn, err = route.dialXrayServer(t.Context(), target, "tcp", "vpn.test:443", owntraffic.Path{})
	if err != nil {
		t.Fatalf("cached redial with own-traffic server down = %v", err)
	}
	conn.Close()
	literal := xrayconfig.ServerDialTarget{Link: "vmess://lit", Host: "3000::99"}
	conn, err = route.dialXrayServer(t.Context(), literal, "tcp", "[3000::99]:443", owntraffic.Path{})
	if err != nil {
		t.Fatalf("literal dial with own-traffic server down = %v", err)
	}
	conn.Close()
	if carrierOpens.Load() != 1 {
		t.Fatalf("cached/literal dials opened carrier %d times, want 1", carrierOpens.Load())
	}

	// The next lookup opens a carrier of its own only once the first is gone.
	awaitPathRelease(t, carrierReleased)
	ownTrafficDown.Store(false)
	rejectFirstIP.Store(true)
	answer.Store(secondIP)
	conn, err = route.dialXrayServer(t.Context(), target, "tcp", "vpn.test:443", owntraffic.Path{})
	if err != nil {
		t.Fatalf("re-resolve after cached IP failure = %v", err)
	}
	conn.Close()
	if carrierOpens.Load() != 2 || dialed[len(dialed)-1] != "[3000::13]:443" {
		t.Fatalf("retry opens = %d, dials = %v", carrierOpens.Load(), dialed)
	}
}

func TestXrayManagedActiveServerSelfRecursionFailsFast(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	link := fmt.Sprintf("vmess://%s@entry.test:443", id)
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	session := owntraffic.NewSession()
	defer session.Close()

	var inst *xrayCore.Instance
	route := ownTrafficRoute{
		session: session,
		policy: owntraffic.Policy{
			Version: 1, Revision: 1, Scope: "vpn", Kind: owntraffic.Server,
			DNS:        &owntraffic.DNS{Transport: "doh", Address: "[3000::53]:443", TLSName: "resolver.test"},
			Candidates: []owntraffic.Candidate{{Engine: "xray", Link: link}},
		},
		backend: owntraffic.Backend{
			Physical: func(context.Context) (owntraffic.Path, error) {
				return owntraffic.Path{
					ID: "underlay",
					Dial: func(context.Context, string, string) (net.Conn, error) {
						t.Error("self-recursive lookup reached physical dial")
						return nil, owntraffic.Unavailable
					},
				}, nil
			},
			ActiveServer: func(context.Context, owntraffic.Policy) (owntraffic.Path, bool) {
				return owntraffic.Path{
					ID: "active-vpn",
					Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
						return xraydialer.DialManagedTCP(ctx, inst, xrayconfig.OutboundTag, addr)
					},
				}, true
			},
		},
	}

	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return route })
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

	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	target := xrayconfig.ServerDialTarget{Link: link, Host: "entry.test"}
	_, err = route.dialXrayServer(ctx, target, "tcp", "entry.test:443", owntraffic.Path{})
	elapsed := time.Since(started)
	if !errors.Is(err, owntraffic.Unavailable) {
		t.Fatalf("self-recursive dial error = %v, want Unavailable", err)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("self-recursive lookup stalled for %s instead of failing fast", elapsed)
	}
}

func TestXrayManagedActiveServerMuxSelfRecursionFailsFast(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	link := fmt.Sprintf("vmess://%s@entry.test:443", id)
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	if err := xrayconfig.ApplyMux(res.Config, res.OutboundTags, res.VisionTags, 8, 0); err != nil {
		t.Fatal(err)
	}
	session := owntraffic.NewSession()
	defer session.Close()

	var inst *xrayCore.Instance
	route := ownTrafficRoute{
		session: session,
		policy: owntraffic.Policy{
			Version: 1, Revision: 1, Scope: "vpn", Kind: owntraffic.Server,
			DNS:        &owntraffic.DNS{Transport: "doh", Address: "[3000::53]:443", TLSName: "resolver.test"},
			Candidates: []owntraffic.Candidate{{Engine: "xray", Link: link}},
		},
		backend: owntraffic.Backend{
			Physical: func(context.Context) (owntraffic.Path, error) {
				return owntraffic.Path{
					ID: "underlay",
					Dial: func(context.Context, string, string) (net.Conn, error) {
						t.Error("mux self-recursive lookup reached physical dial")
						return nil, owntraffic.Unavailable
					},
				}, nil
			},
			ActiveServer: func(context.Context, owntraffic.Policy) (owntraffic.Path, bool) {
				return owntraffic.Path{
					ID: "active-vpn",
					Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
						return xraydialer.DialManagedTCP(ctx, inst, xrayconfig.OutboundTag, addr)
					},
				}, true
			},
		},
	}

	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return route })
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

	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	target := xrayconfig.ServerDialTarget{Link: link, Host: "entry.test"}
	_, err = route.dialXrayServer(ctx, target, "tcp", "entry.test:443", owntraffic.Path{})
	elapsed := time.Since(started)
	if !errors.Is(err, owntraffic.Unavailable) {
		t.Fatalf("mux self-recursive dial error = %v, want Unavailable", err)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("mux self-recursive lookup stalled for %s instead of failing fast", elapsed)
	}
}

func TestXrayManagedActiveServerGRPCSelfRecursionFailsFast(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	link := fmt.Sprintf("vless://%s@entry.test:443?type=grpc&serviceName=svc&security=tls", id)
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	session := owntraffic.NewSession()
	defer session.Close()

	var inst *xrayCore.Instance
	route := ownTrafficRoute{
		session: session,
		policy: owntraffic.Policy{
			Version: 1, Revision: 1, Scope: "vpn", Kind: owntraffic.Server,
			DNS:        &owntraffic.DNS{Transport: "doh", Address: "[3000::53]:443", TLSName: "resolver.test"},
			Candidates: []owntraffic.Candidate{{Engine: "xray", Link: link}},
		},
		backend: owntraffic.Backend{
			Physical: func(context.Context) (owntraffic.Path, error) {
				return owntraffic.Path{
					ID: "underlay",
					Dial: func(context.Context, string, string) (net.Conn, error) {
						t.Error("gRPC self-recursive lookup reached physical dial")
						return nil, owntraffic.Unavailable
					},
				}, nil
			},
			ActiveServer: func(context.Context, owntraffic.Policy) (owntraffic.Path, bool) {
				return owntraffic.Path{
					ID: "active-vpn",
					Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
						return xraydialer.DialManagedTCP(ctx, inst, xrayconfig.OutboundTag, addr)
					},
				}, true
			},
		},
	}

	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return route })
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

	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	target := xrayconfig.ServerDialTarget{Tag: xrayconfig.OutboundTag, Link: link, Host: "entry.test"}
	_, err = route.dialXrayServer(ctx, target, "tcp", "entry.test:443", owntraffic.Path{})
	elapsed := time.Since(started)
	if !errors.Is(err, owntraffic.Unavailable) {
		t.Fatalf("gRPC self-recursive dial error = %v, want Unavailable", err)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("gRPC self-recursive lookup stalled for %s instead of failing fast", elapsed)
	}
}

func TestXrayManagedLegitimateMuxWorkerJoinsInFlightResolution(t *testing.T) {
	enableTestManagedSockets(t)
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	serverPort := startLocalVMessServer(t, id, "")
	muxLink := fmt.Sprintf("vmess://%s@entry.test:%d", id, serverPort)
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{muxLink}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	if err := xrayconfig.ApplyMux(res.Config, res.OutboundTags, res.VisionTags, 8, 0); err != nil {
		t.Fatal(err)
	}
	session := owntraffic.NewSession()
	defer session.Close()

	checkedIP := netip.MustParseAddr("3000::12")
	lookupStarted := make(chan struct{})
	releaseLookup := make(chan struct{})
	var lookupOnce sync.Once
	var lookupCalls, physicalDials atomic.Int32

	route := ownTrafficRoute{
		session: session,
		policy: owntraffic.Policy{
			Version: 1, Revision: 1, Scope: "vpn", Kind: owntraffic.Server,
			Candidates: []owntraffic.Candidate{{Engine: "xray", Link: "vmess://anchor"}},
		},
		backend: owntraffic.Backend{
			Physical: func(context.Context) (owntraffic.Path, error) {
				return owntraffic.Path{
					ID: "underlay",
					Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
						if addr != net.JoinHostPort("3000::12", strconv.Itoa(serverPort)) {
							t.Errorf("unexpected physical dial %q", addr)
							return nil, owntraffic.AddressRejected
						}
						physicalDials.Add(1)
						return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(serverPort)))
					},
				}, nil
			},
			ActiveServer: func(context.Context, owntraffic.Policy) (owntraffic.Path, bool) {
				return owntraffic.Path{
					ID: "active-anchor", ResolverID: "anchor-doh",
					Dial: (&net.Dialer{}).DialContext,
					Lookup: func(ctx context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
						lookupCalls.Add(1)
						lookupOnce.Do(func() { close(lookupStarted) })
						select {
						case <-releaseLookup:
						case <-ctx.Done():
							return owntraffic.Answers{}, ctx.Err()
						}
						if family != owntraffic.IPv6 {
							return owntraffic.Answers{}, owntraffic.Destination
						}
						return owntraffic.Answers{Addresses: []netip.Addr{checkedIP}}, nil
					},
				}, true
			},
		},
	}

	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return route })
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
	if err := managed.attach(inst); err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}

	// Leader starts resolving entry.test via ActiveServer (an unrelated anchor path).
	leaderErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, err := route.dialXrayServer(ctx, xrayconfig.ServerDialTarget{Tag: xrayconfig.OutboundTag, Link: muxLink, Host: "entry.test"}, "tcp", net.JoinHostPort("entry.test", strconv.Itoa(serverPort)), owntraffic.Path{})
		if conn != nil {
			conn.Close()
		}
		leaderErr <- err
	}()

	select {
	case <-lookupStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("leader lookup did not start")
	}

	// While resolution is in flight, a legitimate mux worker dials proxy (entry.test).
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "mux-joined")
	}))
	defer origin.Close()

	muxDone := make(chan error, 1)
	go func() {
		tr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return xraydialer.DialManagedTCP(ctx, inst, xrayconfig.OutboundTag, addr)
		}, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(origin.URL)
		if err != nil {
			muxDone <- err
			return
		}
		body, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr != nil || string(body) != "mux-joined" {
			muxDone <- fmt.Errorf("body=%q err=%v", body, rerr)
			return
		}
		muxDone <- nil
	}()

	// Give the mux worker time to reach dialXrayServer and join ResolveCached; it must not abort the leader.
	select {
	case err := <-leaderErr:
		close(releaseLookup)
		t.Fatalf("legitimate mux worker aborted in-flight resolution: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseLookup)

	if err := <-leaderErr; err != nil {
		t.Fatalf("leader dial failed: %v", err)
	}
	if err := <-muxDone; err != nil {
		t.Fatalf("legitimate mux worker failed: %v", err)
	}
	if lookupCalls.Load() != 2 || physicalDials.Load() < 2 {
		t.Fatalf("lookupCalls=%d physicalDials=%d, want 2 lookups (coalesced) and >=2 dials", lookupCalls.Load(), physicalDials.Load())
	}
}

func TestXrayManagedRecursionGuardMatchesLookupFlowAndOutbound(t *testing.T) {
	enableTestManagedSockets(t)
	session := owntraffic.NewSession()
	defer session.Close()
	otherSession := owntraffic.NewSession()
	defer otherSession.Close()
	inst, otherInst := &xrayCore.Instance{}, &xrayCore.Instance{}
	guard := resolvingGuard{resolution: make(chan struct{})}
	defer guard.finish()
	const tag = xrayconfig.OutboundTag
	ctx := withResolvingGuard(t.Context(), session, "entry.test", &guard)
	xraydialer.NotifyOutboundDial(ctx, inst, tag)
	node := func(ctx context.Context) *resolvingNode {
		n, _ := xraydialer.RecursionGuard(ctx).(*resolvingNode)
		return n
	}

	if got := selfRecursionGuard(node(ctx), session, inst, tag, "ENTRY.test.", guard.resolution); got != &guard {
		t.Fatal("socket opened by the lookup did not match the guard")
	}
	if got := selfRecursionGuard(node(ctx), session, inst, tag, "ENTRY.test.", make(chan struct{})); got != nil {
		t.Fatal("another resolution of the same name matched the guard")
	}
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		session *owntraffic.Session
		inst    *xrayCore.Instance
		tag     string
		host    string
	}{
		{"unrelated flow", t.Context(), session, inst, tag, "entry.test"},
		{"other outbound", ctx, session, inst, "other", "entry.test"},
		{"other host", ctx, session, inst, tag, "other.test"},
		{"other instance", ctx, session, otherInst, tag, "entry.test"},
		{"other session", ctx, otherSession, inst, tag, "entry.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := selfRecursionGuard(node(tc.ctx), tc.session, tc.inst, tc.tag, tc.host, guard.resolution); got != nil {
				t.Fatal("socket unrelated to the lookup matched the guard")
			}
		})
	}
}

func TestXrayManagedMuxRejectsRecursionInEitherOrder(t *testing.T) {
	guard := &resolvingGuard{resolution: make(chan struct{})}
	defer guard.finish()
	node := &resolvingNode{guard: guard}
	var dependency muxDialDependency
	carrier := xrayDialAttribution{dependency: &dependency}
	lookup := xrayDialAttribution{node: node}
	cycle := false
	wait := &muxResolutionWait{resolution: guard.resolution, rejects: func(a xrayDialAttribution) bool {
		cycle = a.anyLiveLookupLocked(func(n *resolvingNode) bool { return n.guard == guard })
		return cycle
	}}
	if !carrier.waitOn(wait) || cycle {
		t.Fatal("a cache join without an admitted lookup was refused")
	}
	if dependency.tryTrackLookup(lookup) || cycle {
		t.Fatal("lookup must skip the waiting lane without aborting its own resolution")
	}
	dependency.resolved(wait)
	if !dependency.tryTrackLookup(lookup) {
		t.Fatal("lane without a pending resolution refused the lookup")
	}
	if carrier.waitOn(wait) || !cycle {
		t.Fatal("worker joined a resolution it was already carrying")
	}
}

func TestXrayManagedMuxDirectGuardTakesPriority(t *testing.T) {
	enableTestManagedSockets(t)
	s := owntraffic.NewSession()
	defer s.Close()
	inst := &xrayCore.Instance{}
	target := xrayconfig.ServerDialTarget{Tag: "entry", Host: "entry.test"}
	guard := &resolvingGuard{resolution: make(chan struct{})}
	defer guard.finish()
	direct := withResolvingGuard(t.Context(), s, target.Host, guard)
	xraydialer.NotifyOutboundDial(direct, inst, target.Tag)
	indirect := withResolvingGuard(t.Context(), s, target.Host, guard)
	a := dialAttribution(indirect)
	a.dependency = &muxDialDependency{}
	if !a.dependency.tryTrackLookup(dialAttribution(direct)) {
		t.Fatal("could not attach the direct lookup to the lane")
	}
	wait := &muxResolutionWait{resolution: guard.resolution, rejects: func(a xrayDialAttribution) bool {
		return a.rejectRecursiveWait(s, inst, target, guard.resolution, nil)
	}}
	if a.waitOn(wait) || !guard.recursed.Load() {
		t.Fatal("the cross-outbound match hid the direct recursion")
	}
}

func TestXrayManagedRecursionAcrossEndpointKeys(t *testing.T) {
	enableTestManagedSockets(t)
	t.Run("no other answer", func(t *testing.T) { testXrayManagedRecursionAcrossEndpointKeys(t, false) })
	t.Run("preserves checked IPv4 answer", func(t *testing.T) { testXrayManagedRecursionAcrossEndpointKeys(t, true) })
}

func testXrayManagedRecursionAcrossEndpointKeys(t *testing.T, ipv4Answer bool) {
	t.Helper()
	session := owntraffic.NewSession()
	defer session.Close()
	inst := &xrayCore.Instance{}
	const host = "entry.test"
	first := xrayconfig.ServerDialTarget{Tag: "first", Host: host, Link: "vmess://first"}
	second := xrayconfig.ServerDialTarget{Tag: "second", Host: host, Link: "vmess://second"}
	route := ownTrafficRoute{
		session: session,
		policy: owntraffic.Policy{Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.Server,
			Candidates: []owntraffic.Candidate{{Engine: "xray", Link: first.Link}, {Engine: "xray", Link: second.Link}}},
	}
	if serverCacheKey(route.policy, first) == serverCacheKey(route.policy, second) {
		t.Fatal("fixture must use different endpoint keys")
	}
	var physicalDials atomic.Int32
	underlay := owntraffic.Path{ID: "underlay", Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		physicalDials.Add(1)
		if !ipv4Answer || addr != "127.0.0.1:443" {
			return nil, owntraffic.AddressRejected
		}
		local, peer := net.Pipe()
		_ = peer.Close()
		return local, nil
	}}
	route.backend.ActiveServer = func(context.Context, owntraffic.Policy) (owntraffic.Path, bool) {
		return owntraffic.Path{
			ID: "active", ResolverID: "shared", Dial: underlay.Dial,
			Lookup: func(ctx context.Context, _ string, family owntraffic.Family) (owntraffic.Answers, error) {
				if family != owntraffic.IPv6 {
					if ipv4Answer {
						return owntraffic.Answers{Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, nil
					}
					return owntraffic.Answers{}, owntraffic.Destination
				}
				xraydialer.NotifyOutboundDial(ctx, inst, second.Tag)
				ctx = context.WithValue(ctx, managedOutboundContextKey{}, inst)
				conn, err := route.dialXrayServer(ctx, second, "tcp", host+":443", underlay)
				if conn != nil {
					_ = conn.Close()
					err = owntraffic.Destination
				}
				return owntraffic.Answers{}, err
			},
		}, true
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type result struct {
		endpoint owntraffic.Endpoint
		err      error
	}
	done := make(chan result, 1)
	go func() {
		endpoint, _, release, _, err := route.resolveXrayServer(ctx, first, underlay, underlay)
		if release != nil {
			release()
		}
		done <- result{endpoint, err}
	}()
	select {
	case got := <-done:
		if ipv4Answer {
			if got.err != nil || len(got.endpoint.Addresses) != 1 || got.endpoint.Addresses[0].String() != "127.0.0.1" || physicalDials.Load() != 1 {
				t.Fatalf("IPv4 fallback = %v, %v; physical dials = %d", got.endpoint.Addresses, got.err, physicalDials.Load())
			}
		} else if !errors.Is(got.err, owntraffic.Unavailable) || physicalDials.Load() != 0 {
			t.Fatalf("shared DNS recursion = %v; physical dials = %d", got.err, physicalDials.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recursive socket waited for its own DNS answer")
	}
}

func TestXrayManagedRecursionDoesNotCloseResolverUnderCacheLock(t *testing.T) {
	s := owntraffic.NewSession()
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	const host = "entry.test"
	var guard resolvingGuard
	local, peer := net.Pipe()
	defer peer.Close()
	closeAllowed := make(chan struct{})
	allowClose := sync.OnceFunc(func() { close(closeAllowed) })
	defer allowClose()
	closed := make(chan struct{})
	reportClosed := sync.OnceFunc(func() { close(closed) })
	var closes atomic.Int32
	path := wrapActiveServerGuard(owntraffic.Path{Dial: func(context.Context, string, string) (net.Conn, error) {
		return resolverCloseProbe{Conn: local, close: func() error {
			<-closeAllowed
			closes.Add(1)
			err := local.Close()
			reportClosed()
			return err
		}}, nil
	}}, s, host, &guard)
	conn, err := path.Dial(ctx, "tcp", "127.0.0.1:853")
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	leader := make(chan error, 1)
	resolve := func(work context.Context) (owntraffic.Endpoint, func(), error) {
		close(started)
		<-work.Done()
		return owntraffic.Endpoint{}, nil, work.Err()
	}
	go func() {
		_, _, _, _, err := s.ResolveCached(ctx, host, host, resolve)
		leader <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("lookup did not start")
	}
	joined := make(chan error, 1)
	go func() {
		_, _, _, _, err := s.ResolveCachedWithJoinCheck(ctx, host, host, func(<-chan struct{}) error {
			guard.abort()
			return owntraffic.Unavailable
		}, nil)
		joined <- err
	}()
	select {
	case err := <-joined:
		if !errors.Is(err, owntraffic.Unavailable) {
			t.Errorf("rejected join = %v", err)
		}
	case <-time.After(time.Second):
		t.Error("join waited for the backend connection to close")
	}
	allowClose()
	select {
	case <-closed:
	case <-ctx.Done():
		t.Error("aborted lookup did not close the resolver connection")
	}
	cancel()
	<-leader
	_ = conn.Close()
	if got := closes.Load(); got != 1 {
		t.Fatalf("backend close calls = %d, want one", got)
	}
}

type resolverCloseProbe struct {
	net.Conn
	close func() error
}

func (c resolverCloseProbe) Close() error { return c.close() }

func TestXrayManagedLateOutboundDialNotificationDoesNotStickGuard(t *testing.T) {
	enableTestManagedSockets(t)
	session := owntraffic.NewSession()
	defer session.Close()
	inst := &xrayCore.Instance{}
	var guard resolvingGuard

	var capturedCtx context.Context
	wrapped := wrapActiveServerGuard(owntraffic.Path{
		ID: "active",
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			capturedCtx = ctx
			return nil, owntraffic.Unavailable
		},
	}, session, "entry.test", &guard)
	if _, err := wrapped.Dial(t.Context(), "tcp", "[3000::53]:443"); !errors.Is(err, owntraffic.Unavailable) {
		t.Fatalf("wrapped dial = %v, want Unavailable", err)
	}
	node, _ := xraydialer.RecursionGuard(capturedCtx).(*resolvingNode)
	if node == nil {
		t.Fatal("active lookup has no recursion marker")
	}
	guard.finish()
	guard.addCancel(func() {})
	if len(guard.cancels) != 0 {
		t.Fatal("completed guard retained dial cancellation callbacks")
	}

	// A dispatched flow can reach its outbound after the lookup has finished.
	xraydialer.NotifyOutboundDial(capturedCtx, inst, xrayconfig.OutboundTag)

	if len(node.dials) != 0 {
		t.Fatal("late NotifyOutboundDial registered an outbound for a completed guard")
	}

	// A subsequent dial of that outbound must proceed normally rather than abort as recursion.
	checkedIP := netip.MustParseAddr("3000::12")
	route := ownTrafficRoute{
		session: session,
		policy:  owntraffic.Policy{Version: 1, Revision: 1, Scope: "vpn", Kind: owntraffic.PhysicalDirect},
		backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{
				ID: "underlay", ResolverID: "system",
				Lookup: func(_ context.Context, _ string, family owntraffic.Family) (owntraffic.Answers, error) {
					if family != owntraffic.IPv6 {
						return owntraffic.Answers{}, owntraffic.Destination
					}
					return owntraffic.Answers{Addresses: []netip.Addr{checkedIP}}, nil
				},
				Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
					local, remote := net.Pipe()
					remote.Close()
					return local, nil
				},
			}, nil
		}},
	}
	ctx := context.WithValue(context.WithoutCancel(capturedCtx), managedOutboundContextKey{}, inst)
	conn, err := route.dialXrayServer(ctx, xrayconfig.ServerDialTarget{Tag: xrayconfig.OutboundTag, Link: "vmess://entry", Host: "entry.test"}, "tcp", "entry.test:443", owntraffic.Path{})
	if err != nil {
		t.Fatalf("later dial after late NotifyOutboundDial failed: %v", err)
	}
	conn.Close()
}

func TestXrayManagedFirstHopAnswerKeptAcrossZeroTTLAndDialRetries(t *testing.T) {
	enableTestManagedSockets(t)
	first := netip.MustParseAddr("3000::1")
	second := netip.MustParseAddr("3000::2")
	link := "ss://YWVzLTEyOC1nY206dGVzdHBhc3M=@entry.test:443"
	var lookups atomic.Int32
	var dials atomic.Int32
	var answer atomic.Value
	answer.Store(first)

	route := ownTrafficRoute{
		session: owntraffic.NewSession(),
		policy: owntraffic.Policy{
			Version: 1, Revision: 1, Scope: "fixture", Kind: owntraffic.Server, SystemDNS: true,
			Candidates: []owntraffic.Candidate{{Engine: "xray", Link: link}},
		},
		backend: owntraffic.Backend{Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{
				ID: "underlay", ResolverID: "system",
				Lookup: func(_ context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
					n := lookups.Add(1)
					if name != "entry.test" {
						t.Errorf("physical DNS asked for %q", name)
					}
					if family != owntraffic.IPv6 {
						return owntraffic.Answers{}, owntraffic.Destination
					}
					ip := answer.Load().(netip.Addr)
					if n >= 1 {
						answer.Store(second)
					}
					return owntraffic.Answers{Addresses: []netip.Addr{ip}, TTLKnown: true, TTL: 0}, nil
				},
				Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
					dials.Add(1)
					if addr != netip.AddrPortFrom(first, 443).String() {
						t.Errorf("retry dialed %q, want %s", addr, netip.AddrPortFrom(first, 443))
					}
					return nil, owntraffic.Unavailable
				},
			}, nil
		}},
	}
	defer route.session.Close()

	// Exercise xray's real Shadowsocks 5-attempt retry loop with TTL=0.
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return route })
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
	if err := managed.attach(inst); err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		conn, err := xraydialer.DialManagedTCP(ctx, inst, xrayconfig.OutboundTag, "127.0.0.1:80")
		if err == nil {
			_, _ = conn.Write([]byte("ping"))
			_, _ = conn.Read(make([]byte, 1))
			conn.Close()
		}
		cancel()
	}
	if dials.Load() < 5 {
		t.Fatalf("expected xray retry loop to reuse checked set, got only %d dials", dials.Load())
	}
	if lookups.Load() != 2 {
		t.Fatalf("physical queries across TTL=0 and dial retries = %d, want 2", lookups.Load())
	}
}

func TestManagedServerDNSRequiresCapabilityAndAcceptedPolicy(t *testing.T) {
	prevEnabled := ownTrafficV1Enabled
	prevPartial := ownTrafficAllowPartialAdapters
	appTraffic.mu.Lock()
	prevPolicy, prevSession, prevState := appTraffic.policy, appTraffic.session, appTraffic.state
	prevOwner, prevScopes, prevPaths := appTraffic.stateOwner, appTraffic.scopes, appTraffic.paths
	prevBackend := appTraffic.backend
	appTraffic.policy = owntraffic.Policy{}
	appTraffic.session = nil
	appTraffic.state = owntraffic.Result{}
	appTraffic.stateOwner = ""
	appTraffic.scopes = nil
	appTraffic.paths = nil
	appTraffic.backend = owntraffic.Backend{}
	appTraffic.mu.Unlock()
	t.Cleanup(func() {
		ownTrafficV1Enabled = prevEnabled
		ownTrafficAllowPartialAdapters = prevPartial
		appTraffic.mu.Lock()
		if appTraffic.session != nil {
			appTraffic.session.Close()
		}
		appTraffic.policy, appTraffic.session, appTraffic.state = prevPolicy, prevSession, prevState
		appTraffic.stateOwner, appTraffic.scopes, appTraffic.paths = prevOwner, prevScopes, prevPaths
		appTraffic.backend = prevBackend
		appTraffic.mu.Unlock()
	})

	validOpt := `{"version":1,"revision":1,"scope":"fixture","kind":"physicalDirect"}`
	reqWith := func(raw string) EngineStartRequest {
		if raw == "" {
			return EngineStartRequest{}
		}
		return EngineStartRequest{Opts: map[string]string{ownTrafficOption: raw}}
	}
	managed := func(req EngineStartRequest) bool {
		t.Helper()
		o, err := optsFromRequest(req, "xray")
		if err != nil {
			t.Fatal(err)
		}
		return o.managedServerDNS
	}

	ownTrafficV1Enabled = false
	ownTrafficAllowPartialAdapters = true
	if managed(reqWith(validOpt)) {
		t.Fatal("managedServerDNS turned on while capability was disabled")
	}

	ownTrafficV1Enabled = true
	if managed(reqWith(validOpt)) {
		t.Fatal("managedServerDNS turned on without a registered backend")
	}

	RegisterOwnTrafficBackend(owntraffic.Backend{
		Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{ID: "underlay", Dial: (&net.Dialer{}).DialContext}, nil
		},
	})
	if managed(reqWith("")) {
		t.Fatal("managedServerDNS turned on without an ownTraffic option")
	}
	if _, err := optsFromRequest(reqWith("{malformed"), "xray"); !errors.Is(err, owntraffic.InvalidPolicy) {
		t.Fatalf("malformed ownTraffic option with capability on = %v, want InvalidPolicy", err)
	}
	if _, err := optsFromRequest(reqWith(validOpt), "xray"); !errors.Is(err, owntraffic.Unavailable) {
		t.Fatalf("valid ownTraffic option before any policy was installed = %v, want Unavailable", err)
	}

	// Installing the valid policy below would queue an event if this sink stayed registered.
	t.Run("malformed seed", func(t *testing.T) {
		controller := &CoreController{}
		var statusCode atomic.Int32
		var statusMsg atomic.Value
		statusMsg.Store("")
		setStatusSink(func(code int32, msg string) {
			statusCode.Store(code)
			statusMsg.Store(msg)
		})
		t.Cleanup(func() { setStatusSink(nil) })
		badStart := EngineStartRequest{
			Config: "vless://01234567-89ab-cdef-0123-456789abcdef@never-device-resolve.test:443?security=none",
			Opts:   map[string]string{ownTrafficOption: "{malformed", "proxyPort": "1080"},
		}
		if got := controller.engineStart("xray", badStart); got != glitchCoreResultError {
			t.Fatalf("engineStart with malformed seed = %d, want error", got)
		}
		if code, msg := statusCode.Load(), statusMsg.Load().(string); code != EngineError || !strings.Contains(msg, string(owntraffic.InvalidPolicy)) {
			t.Fatalf("engineStart malformed seed status = %d %q, want EngineError with %q", code, msg, owntraffic.InvalidPolicy)
		}
		if got := controller.HandleXrayIsRunning(); got == glitchCoreResultSuccess {
			t.Fatal("xray started after malformed ownTraffic seed")
		}
		statusCode.Store(0)
		statusMsg.Store("")
		if got := controller.HandleXrayStart(badStart); got != glitchCoreResultError {
			t.Fatalf("HandleXrayStart with malformed seed = %d, want error", got)
		}
		if code, msg := statusCode.Load(), statusMsg.Load().(string); code != EngineError || !strings.Contains(msg, string(owntraffic.InvalidPolicy)) {
			t.Fatalf("HandleXrayStart malformed seed status = %d %q, want EngineError with %q", code, msg, owntraffic.InvalidPolicy)
		}
	})

	if statusCallbackRegistered.Load() {
		t.Fatal("malformed start left its status sink registered")
	}
	p, err := ownTrafficFromRequest(reqWith(validOpt))
	if err != nil {
		t.Fatal(err)
	}
	if err := installOwnTrafficPolicy(p); err != nil {
		t.Fatal(err)
	}
	if _, err := optsFromRequest(reqWith("{malformed"), "xray"); !errors.Is(err, owntraffic.InvalidPolicy) {
		t.Fatalf("malformed seed with prior session = %v, want InvalidPolicy", err)
	}
	if !managed(reqWith(validOpt)) {
		t.Fatal("managedServerDNS stayed off when capability was on and policy was installed")
	}

	// Registering an engine without an own-traffic adapter turns the capability back off.
	ownTrafficAllowPartialAdapters = false
	stub := ownTrafficStartEngine{}
	registerEngine(stub)
	defer delete(engineRegistry, stub.ID())
	if managed(reqWith(validOpt)) {
		t.Fatal("managedServerDNS turned on while a linked engine lacked an own-traffic adapter")
	}
}
