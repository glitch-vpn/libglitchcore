//go:build !no_mihomo && !no_xray

package mihomoconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/proxydialer"
	C "github.com/metacubex/mihomo/constant"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestDocumentHopLookup(t *testing.T) {
	resolver, askers := startDNS(t, map[string]string{"up.test": "192.0.2.1", "down.test": "192.0.2.2"})
	first, err := ProxyMapFromLink(startFirstHop(t))
	if err != nil {
		t.Fatal(err)
	}
	via := fmt.Sprintf(`,{"type":"ss","server":"127.0.0.1","port":%v,"cipher":"chacha20-ietf-poly1305","password":"pw"}`, first["port"])
	for _, settings := range []string{
		`"type":"ss","cipher":"aes-256-gcm","password":"pw"`,
		`"type":"socks5","tls":true`,
		`"type":"mieru","username":"u","password":"pw","transport":"UDP"`,
		`"type":"vmess",` + docUser + `,"cipher":"auto","alterId":0,"network":"mkcp"`,
		`"type":"vless",` + docUser + `,"network":"xhttp","tls":true,"alpn":["h3"],"XHTTP_OPTS":{"download_settings":{"server":"down.test"}}`,
	} {
		link := stored(`{"server":"up.test","port":443,` + settings + "}" + via)
		count := len(askers())
		if _, err := CheckLink(link, ""); err != nil || len(askers()) != count {
			t.Fatalf("offline check: %v", err)
		}
		raw, _, err := buildRaw([]string{link}, Inbound{MixedPort: 7890}, Options{HopResolver: resolver}, routing.Profile{})
		if err != nil {
			t.Fatal(err)
		}
		if len(askers()) != count {
			t.Fatal("start resolved a hop")
		}
		if err := resolveTestHop(t, raw, resolver); err != nil {
			t.Fatal(err)
		}
		exit := proxyNamed(t, raw.Proxy, "exit")
		if exit["server"] != "192.0.2.1" {
			t.Error("unresolved upload")
		}
		if exit["type"] == "socks5" && exit["name-cert-verify"] != "up.test" {
			t.Error("lost SOCKS certificate name")
		}
		if exit["network"] == "xhttp" {
			ds := exit["xhttp-opts"].(map[string]any)["download-settings"].(map[string]any)
			if ds["server"] != "192.0.2.2" || ds["servername"] != "down.test" || exit["servername"] != "up.test" {
				t.Error("download did not inherit HTTP/3 or lost its TLS name")
			}
		}
	}
	got := askers()
	if len(got) != 6 {
		t.Fatalf("lookups: %d", len(got))
	}
	for _, ip := range got {
		if ip != "127.0.0.3" {
			t.Error("lookup bypassed the entry")
		}
	}
}

func TestDocumentSilentPool(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	silent := stored(fmt.Sprintf(`{"type":"ss","server":"exit.test","port":443,"cipher":"aes-256-gcm","password":"pw"},{"type":"socks5","server":"127.0.0.1","port":%d}`, l.Addr().(*net.TCPAddr).Port))
	healthy := startFirstHop(t)
	resolver, asked := startDNS(t, map[string]string{"echo.test": "127.0.0.1"})
	var many []string
	for range 20 {
		many = append(many, silent)
	}
	for _, links := range [][]string{append(many, healthy), {healthy, silent}, {silent}} {
		started := time.Now()
		cfg, err := BuildConfig(links, Inbound{MixedPort: 7890}, Options{HopResolver: resolver, ProbeURL: "http://127.0.0.1:1/"}, routing.Profile{})
		if err != nil || time.Since(started) > time.Second {
			t.Fatalf("start waited for the relay: %v", err)
		}
		for _, proxy := range cfg.Proxies {
			defer proxy.Close()
		}
		if len(links) > 1 {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			_, err := lookupThrough(ctx, proxydialer.New(cfg.Proxies[GroupTag], false), resolver, "echo.test")
			cancel()
			if err != nil {
				t.Fatal("healthy server unavailable")
			}
		}
	}
	if len(asked()) != 2 {
		t.Fatal("unexpected queries")
	}
	l.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	if c, err := l.Accept(); err == nil {
		c.Close()
		t.Error("start contacted relay")
	}
}

func TestDocumentHopRetry(t *testing.T) {
	dns, asked := startDNS(t, map[string]string{"up.test": "127.0.0.2"})
	cfg, err := BuildConfig([]string{namedPoolLink}, Inbound{MixedPort: 7890}, Options{HopResolver: dns}, chainOf(startFirstHop(t), "socks5://up.test:443"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range cfg.Proxies {
		defer p.Close()
	}
	h := cfg.Proxies["rc-c1-1"].Adapter().(*resolvingHop)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.open(ctx); err == nil {
		t.Fatal("cancelled lookup succeeded")
	}
	for range 2 {
		proxy, err := h.open(t.Context())
		if err != nil || proxy.Addr() != "127.0.0.2:443" {
			t.Fatalf("failed to build resolved hop: %v", err)
		}
	}
	if got := asked(); len(got) != 1 || got[0] != "127.0.0.3" || h.settings["server"] != "up.test" {
		t.Error("expected one relayed lookup and unchanged session settings")
	}
}

func TestDocumentCancelDNSRead(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	first, err := OpenProxy(startFirstHop(t), "")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := lookupThrough(ctx, proxydialer.New(first, false), l.Addr().String(), "later.test")
		done <- err
	}()
	l.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("cancelled DNS request succeeded")
		}
	case <-time.After(time.Second):
		t.Error("cancel left DNS read blocked")
	}
}

func TestDocumentPingContext(t *testing.T) {
	for _, which := range []string{"timeout", "cancel"} {
		t.Run(which, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			link := stored(fmt.Sprintf(`{"type":"hysteria2","server":"exit.test","port":443,"password":"pw"},{"type":"socks5","server":"127.0.0.1","port":%d}`, l.Addr().(*net.TCPAddr).Port))
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			if which == "cancel" {
				cancel()
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			done := make(chan error, 1)
			go func() {
				p, err := OpenProxy(link, "")
				if err == nil {
					_, err = p.DialContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: 80})
					p.Close()
				}
				done <- err
			}()
			l.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
			conn, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if which == "cancel" {
				cancel()
			}
			select {
			case err := <-done:
				if err == nil || ctx.Err() == nil {
					t.Fatal("expected cancelled lookup")
				}
			case <-time.After(time.Second):
				t.Fatal("ping ignored context")
			}
			conn.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("ping retained relay connection")
			}
		})
	}
}

func TestDocumentRuleLinkUDP(t *testing.T) {
	first := startFirstHop(t)
	for _, link := range []string{"ss://aes-256-gcm:pw@localhost:443", "socks5://localhost:443"} {
		dns, asked := startDNS(t, nil)
		cfg, err := BuildConfig([]string{first}, Inbound{MixedPort: 7890}, Options{HopResolver: dns}, chainOf(first, link))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range cfg.Proxies {
			defer p.Close()
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		pc, err := cfg.Proxies["rc-c1-1"].ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: 80})
		cancel()
		if err == nil {
			pc.Close()
			t.Error("unresolved hop dialled")
		}
		if got := asked(); len(got) != 2 || got[0] != "127.0.0.3" || got[1] != "127.0.0.3" {
			t.Errorf("expected both queries through first hop, got %v", got)
		}
	}
}
