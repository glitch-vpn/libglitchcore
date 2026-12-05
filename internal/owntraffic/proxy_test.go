package owntraffic

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
				cfg.RootCAs = x509.NewCertPool()
				cfg.RootCAs.AddCert(proxy.Certificate())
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
