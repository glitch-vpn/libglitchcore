package owntraffic

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
)

func TestHTTPProxiesReceiveTheCheckedNumericAuthority(t *testing.T) {
	target := netip.MustParseAddrPort("[3000::2]:443")
	for _, encrypted := range []bool{false, true} {
		name := "http"
		if encrypted {
			name = "https"
		}
		t.Run(name, func(t *testing.T) {
			proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodConnect || req.Host != target.String() ||
					req.Header.Get("Proxy-Authorization") != "Basic Zml4dHVyZTpwd2Q=" || req.Header.Get("Authorization") != "" {
					t.Error("wrong CONNECT authority or authentication")
				}
				if encrypted && req.TLS.ServerName != "proxy.example.com" {
					t.Error("HTTPS proxy SNI changed")
				}
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\ncarried")
				_ = rw.Flush()
			}))
			if encrypted {
				proxy.StartTLS()
			} else {
				proxy.Start()
			}
			defer proxy.Close()
			link := proxylink.Link{Protocol: proxylink.HTTP, TLS: encrypted, Host: "proxy.example.com", Username: "fixture", Password: "pwd"}
			cfg, err := proxyTLS(link)
			if err != nil {
				t.Fatal(err)
			}
			if encrypted {
				pin := sha256.Sum256(proxy.Certificate().Raw)
				link.Pin = hex.EncodeToString(pin[:])
				cfg, err = proxyTLS(link)
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxy.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			conn, err := connectProxy(ctx, raw, link, cfg, target)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			reply, err := io.ReadAll(conn)
			if err != nil || string(reply) != "carried" {
				t.Fatalf("proxied response = %q, %v", reply, err)
			}
		})
	}
}

func TestHTTPSProxyRejectsTheWrongPinAndName(t *testing.T) {
	proxy := httptest.NewTLSServer(http.NotFoundHandler())
	defer proxy.Close()
	hash := sha256.Sum256(proxy.Certificate().Raw)
	for _, link := range []proxylink.Link{
		{Protocol: proxylink.HTTP, TLS: true, Host: "proxy.example.com", Pin: hex.EncodeToString(make([]byte, 32))},
		{Protocol: proxylink.HTTP, TLS: true, Host: "wrong.test", Pin: hex.EncodeToString(hash[:])},
	} {
		cfg, err := proxyTLS(link)
		if err != nil {
			t.Fatal(err)
		}
		// Establish a trusted chain so the test requires the pin or expected name to reject it.
		cfg.RootCAs = x509.NewCertPool()
		cfg.RootCAs.AddCert(proxy.Certificate())
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxy.Listener.Addr().String())
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		_, err = connectProxy(ctx, raw, link, cfg, netip.AddrPortFrom(testIP2, 443))
		cancel()
		if err != Identity {
			t.Fatalf("invalid proxy identity = %v", err)
		}
	}
}

func TestProxyHandshakeFailureTriesTheNextCheckedAddress(t *testing.T) {
	session := NewSession()
	defer session.Close()
	var tried []string
	physical := Path{ID: "physical",
		Lookup: func(_ context.Context, _ string, family Family) (Answers, error) {
			if family == IPv4 {
				return Answers{}, Destination
			}
			return Answers{Addresses: []netip.Addr{testIP1, testIP2}}, nil
		},
		Dial: func(_ context.Context, _, address string) (net.Conn, error) {
			tried = append(tried, address)
			client, server := net.Pipe()
			if address == "[3000::1]:8080" {
				server.Close()
				return client, nil
			}
			go func() {
				defer server.Close()
				_, _ = http.ReadRequest(bufio.NewReader(server))
				_, _ = io.WriteString(server, "HTTP/1.1 200 Connection Established\r\n\r\n")
			}()
			return client, nil
		}}
	policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: ExternalProxy, SystemDNS: true, Proxy: "http://proxy.test:8080"}
	path, err := (Backend{Physical: func(context.Context) (Path, error) { return physical, nil }}).Open(t.Context(), session, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer release(path)
	conn, err := path.Dial(t.Context(), "tcp", "[3000::2]:443")
	if err != nil || !slices.Equal(tried, []string{"[3000::1]:8080", "[3000::2]:8080"}) {
		t.Fatalf("proxy attempts = %v, error = %v", tried, err)
	}
	conn.Close()
}

func TestProxyHandshakeTimeoutIsAnUnavailablePath(t *testing.T) {
	carrier := netip.AddrPortFrom(testIP1, 8080)
	target := netip.AddrPortFrom(testIP2, 443)
	dial := func(_ context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = http.ReadRequest(bufio.NewReader(server))
			_, _ = io.Copy(io.Discard, server)
		}()
		return client, nil
	}
	if _, err := dialProxyIP(t.Context(), dial, proxylink.Link{Protocol: proxylink.HTTP}, nil, carrier, target, 20*time.Millisecond); err != Unavailable {
		t.Fatalf("unanswered CONNECT = %v", err)
	}
}

func TestProxyRefreshUsesNewAddressesUnderTheSamePathID(t *testing.T) {
	session := NewSession()
	defer session.Close()
	now := time.Unix(100, 0)
	session.now = func() time.Time { return now }
	ip := testIP1
	var dialed string
	physical := Path{ID: "physical",
		Lookup: func(_ context.Context, _ string, family Family) (Answers, error) {
			if family == IPv4 {
				return Answers{}, Destination
			}
			return Answers{Addresses: []netip.Addr{ip}, TTLKnown: true, TTL: time.Second}, nil
		},
		Dial: func(_ context.Context, _, address string) (net.Conn, error) {
			dialed = address
			return nil, Unavailable
		}}
	policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: ExternalProxy, SystemDNS: true, Proxy: "http://proxy.test:8080"}
	backend := Backend{Physical: func(context.Context) (Path, error) { return physical, nil }}
	path, err := backend.Open(t.Context(), session, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer release(path)
	now, ip = now.Add(time.Second), testIP2
	if _, err := path.Dial(t.Context(), "tcp", "[3000::1]:443"); err != Unavailable || dialed != "[3000::2]:8080" {
		t.Fatalf("proxy refresh dial = %s, %v", dialed, err)
	}
	refreshed, err := backend.Open(t.Context(), session, policy)
	if err != nil || refreshed.ID != path.ID {
		t.Fatalf("proxy address changed path ID: %v", err)
	}
	release(refreshed)
	now, ip, dialed = now.Add(time.Second), netip.IPv6Loopback(), ""
	if _, err := path.Dial(t.Context(), "tcp", "[3000::1]:443"); err != AddressRejected || dialed != "" {
		t.Fatalf("proxy refresh accepted a local answer: dial = %s, error = %v", dialed, err)
	}
}

func TestNamedExternalProxyRejectsLocalBootstrapAnswers(t *testing.T) {
	for _, ip := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.IPv6Loopback()} {
		t.Run(ip.String(), func(t *testing.T) {
			session := NewSession()
			defer session.Close()
			backend := Backend{Physical: func(context.Context) (Path, error) {
				return Path{ID: "physical",
					Lookup: func(_ context.Context, host string, family Family) (Answers, error) {
						if host != "proxy.test" || !inFamily(ip, family) {
							return Answers{}, Destination
						}
						return Answers{Addresses: []netip.Addr{ip}}, nil
					},
					Dial: func(context.Context, string, string) (net.Conn, error) {
						t.Error("proxy dialed a local carrier named by DNS")
						return nil, Unavailable
					}}, nil
			}}
			policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: ExternalProxy,
				SystemDNS: true, Proxy: "http://fixture:fixture@proxy.test:8080"}
			path, err := backend.Open(t.Context(), session, policy)
			release(path)
			if err != AddressRejected {
				t.Fatalf("named proxy bootstrap error = %v", err)
			}
		})
	}
}

func TestSOCKSProxyReceivesNumericAddressType(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	go func() {
		buf := make([]byte, 22)
		if _, err := io.ReadFull(server, buf[:3]); err != nil {
			return
		}
		_, _ = server.Write([]byte{5, 0})
		if _, err := io.ReadFull(server, buf); err != nil {
			return
		}
		ip, _ := netip.AddrFromSlice(buf[4:20])
		if buf[3] != 4 || ip != testIP2 || buf[20] != 1 || buf[21] != 187 {
			t.Error("SOCKS proxy received the wrong numeric target")
		}
		_, _ = server.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := connectProxy(ctx, client, proxylink.Link{Protocol: proxylink.Socks}, nil, netip.AddrPortFrom(testIP2, 443)); err != nil {
		t.Fatal(err)
	}
}

func TestSOCKSProxyEOFBeforeConnectReplyReportsUnavailable(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	gotConnect := make(chan struct{})
	go func() {
		defer server.Close()
		request := make([]byte, 22)
		if _, err := io.ReadFull(server, request[:3]); err != nil {
			return
		}
		if _, err := server.Write([]byte{5, 0}); err != nil {
			return
		}
		if _, err := io.ReadFull(server, request); err == nil {
			close(gotConnect)
		}
	}()
	if err := socksConnect(client, proxylink.Link{Protocol: proxylink.Socks}, netip.AddrPortFrom(testIP2, 443)); err != Unavailable {
		t.Fatalf("proxy closed before replying to CONNECT: %v", err)
	}
	select {
	case <-gotConnect:
	default:
		t.Fatal("fixture closed before the client sent CONNECT")
	}
}

func TestExternalProxyPolicyUsesInjectedPhysicalCarrier(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodConnect || req.Host != "[3000::2]:443" {
			t.Errorf("proxy got %s %s", req.Method, req.Host)
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\nfixture")
		_ = rw.Flush()
	}))
	defer server.Close()
	policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: ExternalProxy, Proxy: server.URL}
	backend := Backend{Physical: func(context.Context) (Path, error) {
		return Path{ID: "physical", Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != server.Listener.Addr().String() {
				t.Errorf("physical dial tried to bypass proxy: %s", address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}}, nil
	}}
	session := NewSession()
	defer session.Close()
	path, err := backend.Open(t.Context(), session, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer release(path)
	conn, err := session.Dial(t.Context(), path, Scope{Owner: policy.Scope}, "tcp", "[3000::2]:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	response, err := io.ReadAll(conn)
	if err != nil || string(response) != "fixture" {
		t.Fatalf("proxy response = %q, %v", response, err)
	}
	if _, err := session.Dial(t.Context(), path, Scope{Owner: policy.Scope}, "tcp", "origin.test:443"); err != NoEligibleRoute {
		t.Fatalf("unresolvable routed name = %v", err)
	}
}
