//go:build !no_xray

package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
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

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/miekg/dns"
	xrayCore "github.com/xtls/xray-core/core"
	xrayProxy "github.com/xtls/xray-core/proxy"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"
)

func TestXrayManagedChainSendsNumericSecondHopThroughTheFirst(t *testing.T) {
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	const response = "through both hops"
	var dohQueries atomic.Int32
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		query := new(dns.Msg)
		if query.Unpack(body) != nil || len(query.Question) != 1 {
			http.Error(w, "dns", http.StatusBadRequest)
			return
		}
		q := query.Question[0]
		if q.Name != "second.test." {
			t.Errorf("in-path DoH asked for %q", q.Name)
		}
		dohQueries.Add(1)
		reply := new(dns.Msg).SetReply(query)
		if q.Qtype == dns.TypeAAAA {
			reply.Answer = []dns.RR{&dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP("3000::13"),
			}}
		}
		wire, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer doh.Close()
	dohPool := x509.NewCertPool()
	dohPool.AddCert(doh.Certificate())

	second := startLocalVMessServer(t, id, "")
	first := startLocalVMessServer(t, id, fmt.Sprintf(`"outbounds":[
			{"protocol":"blackhole"},
			{"tag":"forward-hop","protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","finalRules":[{"action":"allow"}]}},
			{"tag":"forward-dns","protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow"}]}}
		],
		"routing":{"rules":[
			{"type":"field","ip":["3000::13/128"],"port":%q,"outboundTag":"forward-hop"},
			{"type":"field","ip":["3000::53/128"],"port":"443","outboundTag":"forward-dns"}
		]}`, second, doh.Listener.Addr().String(), strconv.Itoa(second)))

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
	var currentRoute atomic.Value
	currentRoute.Store(r)
	managed, err := bindXrayManagedSession(res, func() ownTrafficRoute { return currentRoute.Load().(ownTrafficRoute) })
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

	// Under Direct without in-path DNS, the later hop fails closed without asking the device resolver.
	failTr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return xraydialer.DialManagedTCP(ctx, inst, "rc-chain-1", addr)
	}, DisableKeepAlives: true}
	defer failTr.CloseIdleConnections()
	if resp, err := (&http.Client{Transport: failTr, Timeout: 5 * time.Second}).Get(origin.URL); err == nil {
		resp.Body.Close()
		t.Fatal("later hop connected under Direct without an in-path resolver")
	} else if !errors.Is(err, owntraffic.NoEligibleRoute) {
		t.Fatalf("later hop without in-path DNS error = %v, want NoEligibleRoute", err)
	}

	// With in-path DoH configured under Direct, the real ServerDNS dials [3000::53]:443 through hop 0.
	r.session.Close()
	r.session = owntraffic.NewSession()
	defer r.session.Close()
	r.policy.DNS = &owntraffic.DNS{Transport: "doh", Address: "[3000::53]:443", TLSName: "example.com"}
	currentRoute.Store(r)
	if resp, err := (&http.Client{Transport: failTr, Timeout: 5 * time.Second}).Get(origin.URL); err == nil {
		resp.Body.Close()
		t.Fatal("self-signed DoH unexpectedly passed system roots")
	} else if !errors.Is(err, owntraffic.Identity) {
		t.Fatalf("real ServerDNS through hop 0 = %v, want Identity", err)
	}

	// Supplying the test DoH server's root CA completes the full DoH-through-hop-0 -> hop-1 -> origin flow.
	r.session.Close()
	r.session = owntraffic.NewSession()
	defer r.session.Close()
	currentRoute.Store(r)
	prevChainDNS := chainHopDNSPath
	chainHopDNSPath = func(_ *owntraffic.Session, policy owntraffic.Policy, via owntraffic.Path) owntraffic.Path {
		via.ResolverID = "test-doh"
		via.Lookup = func(ctx context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
			qtype := dns.TypeA
			if family == owntraffic.IPv6 {
				qtype = dns.TypeAAAA
			}
			wire, err := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype).Pack()
			if err != nil {
				return owntraffic.Answers{}, err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+policy.DNS.TLSName+"/dns-query", bytes.NewReader(wire))
			if err != nil {
				return owntraffic.Answers{}, err
			}
			req.Header.Set("Content-Type", "application/dns-message")
			tr := &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return via.Dial(ctx, network, policy.DNS.Address)
				},
				TLSClientConfig:   &tls.Config{RootCAs: dohPool, ServerName: policy.DNS.TLSName},
				DisableKeepAlives: true,
			}
			defer tr.CloseIdleConnections()
			resp, err := (&http.Client{Transport: tr}).Do(req)
			if err != nil {
				return owntraffic.Answers{}, owntraffic.Reason(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return owntraffic.Answers{}, err
			}
			ans := new(dns.Msg)
			if err := ans.Unpack(body); err != nil {
				return owntraffic.Answers{}, err
			}
			var addrs []netip.Addr
			for _, rr := range ans.Answer {
				if aaaa, ok := rr.(*dns.AAAA); ok {
					if ip, ok := netip.AddrFromSlice(aaaa.AAAA); ok {
						addrs = append(addrs, ip.Unmap())
					}
				}
			}
			if len(addrs) == 0 {
				return owntraffic.Answers{}, owntraffic.Destination
			}
			return owntraffic.Answers{Addresses: addrs, TTLKnown: true, TTL: time.Minute}, nil
		}
		return via
	}
	t.Cleanup(func() { chainHopDNSPath = prevChainDNS })

	tr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return xraydialer.DialManagedTCP(ctx, inst, "rc-chain-1", addr)
	}, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	got, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	if body, err := io.ReadAll(got.Body); err != nil || string(body) != response {
		t.Fatalf("chain body = %q, %v", body, err)
	}
	if dohQueries.Load() == 0 {
		t.Fatal("in-path DoH server behind hop 0 received no queries")
	}
}

func TestXrayManagedChainCarriesUDPThroughPreviousHop(t *testing.T) {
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
		wire := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"shadowsocks",
			"settings":{"method":%q,"password":%q,"network":"tcp,udp"}}],%s}`, port, method, password, config)
		inst, err := xrayCore.StartInstance("json", []byte(wire))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = inst.Close() })
		return port
	}

	second := startSS(`"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]`)
	first := startSS(fmt.Sprintf(`"outbounds":[
			{"protocol":"blackhole"},
			{"tag":"forward","protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","finalRules":[{"action":"allow"}]}}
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
	inst, err := xraydialer.NewProbe(built)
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
	if !errors.Is(managed.unmanaged["proxy-1"], owntraffic.Unsupported) {
		t.Fatalf("unmanaged = %+v, want proxy-1 Unsupported", managed.unmanaged)
	}
	built, err := res.Config.Build()
	if err != nil {
		t.Fatalf("xray Build = %v", err)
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

func TestXrayManagedSocks5UDPAcceptsRelayAddress(t *testing.T) {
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
			_, _ = udpEcho.WriteTo(append([]byte("socks-udp:"), buf[:n]...), addr)
		}
	}()

	socksPort := pickLoopbackPort(t)
	wire := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks",
		"settings":{"auth":"password","accounts":[{"user":"alice","pass":"secret"}],"udp":true,"ip":"127.0.0.1"}}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, socksPort)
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
	inst, err := xraydialer.NewProbe(built)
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
	conn, err := xraydialer.DialManaged(ctx, inst, xrayconfig.OutboundTag, "udp", udpEcho.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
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
}

func (c *trackedCloseConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

func TestXrayManagedFailedHandshakeClosesSocketsImmediatelyAcrossTransports(t *testing.T) {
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
			stream: fmt.Sprintf(`{"network":"xhttp","xhttpSettings":{"path":"/h3"},"security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key),
			query:  "type=xhttp&path=/h3&security=tls&alpn=h3&pcs=" + wrongPin,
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
			wire := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
				"settings":{"clients":[{"id":%q}],"decryption":"none"},"streamSettings":%s}],
				"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, port, id, tc.stream)
			srv, err := xrayCore.StartInstance("json", []byte(wire))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })

			var open, maxOpen, total atomic.Int32
			link := fmt.Sprintf("vless://%s@entry.test:%d?%s", id, port, tc.query)
			dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
				ep := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}
				return func(ctx context.Context, network, addr string) (net.Conn, error) {
					return xraydialer.DialChecked(ctx, ep, network, addr, func(ctx context.Context, network, _ string) (net.Conn, error) {
						raw, err := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
						if err != nil {
							return nil, err
						}
						total.Add(1)
						cur := open.Add(1)
						for {
							prev := maxOpen.Load()
							if cur <= prev || maxOpen.CompareAndSwap(prev, cur) {
								break
							}
						}
						return &trackedCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}, nil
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

			// Check before dialer.Release() and before reqCtx is cancelled: failed sockets must already be closed.
			deadline := time.Now().Add(time.Second)
			for open.Load() != 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if total.Load() == 0 {
				t.Fatal("never attempted a managed socket")
			}
			if open.Load() != 0 {
				t.Fatalf("%s leaked %d managed sockets after failed handshake (total=%d maxOpen=%d)", tc.name, open.Load(), total.Load(), maxOpen.Load())
			}
			if maxOpen.Load() > 2 {
				t.Fatalf("%s accumulated %d simultaneous sockets across retries (total=%d)", tc.name, maxOpen.Load(), total.Load())
			}
		})
	}
}
