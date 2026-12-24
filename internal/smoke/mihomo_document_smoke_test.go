//go:build integration && !no_mihomo && !no_xray

package smoke

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestSmoke_MihomoDocument(t *testing.T) {
	echo := echoBody(t, "through mihomo")
	document := func(entries string) string {
		return "mihomo://" + base64.RawURLEncoding.EncodeToString([]byte("["+entries+"]")) + "#exit"
	}
	request := func(t *testing.T, entries string, want bool) {
		t.Helper()
		link := document(entries)
		checkMihomoEcho(t, link, echo.Listener.Addr().String(), want)
	}
	t.Run("raw", func(t *testing.T) {
		port := startXrayManagedInbound(t, "vless", fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID), `{"network":"tcp"}`)
		entry := fmt.Sprintf(`{"type":"vless","server":"127.0.0.1","port":%d,"uuid":%q,"network":"raw"}`, port, testUUID)
		request(t, entry, true)
		request(t, strings.Replace(entry, "raw", "ws", 1), false)
	})
	t.Run("XHTTP", func(t *testing.T) {
		port := startXrayManagedInbound(t, "vless", fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID), `{"network":"xhttp","xhttpSettings":{"path":"/doc","mode":"packet-up"}}`)
		entry := fmt.Sprintf(`{"type":"vless","server":"127.0.0.1","port":%d,"uuid":%q,"network":"xhttp","xhttp-opts":{"path":"/doc","mode":"packet-up"}}`, port, testUUID)
		request(t, entry, true)
		request(t, strings.Replace(entry, `"path":"/doc",`, "", 1), false)
	})
	t.Run("ShadowTLS", func(t *testing.T) {
		decoy := httptest.NewTLSServer(http.NotFoundHandler())
		defer decoy.Close()
		port := freePort(t)
		in, err := inbound.NewShadowSocks(&inbound.ShadowSocksOption{BaseOption: inboundOn("ss", port), Cipher: "aes-256-gcm", Password: "pw",
			ShadowTLS: inbound.ShadowTLS{Enable: true, Version: 3, StrictMode: true, Users: []inbound.ShadowTLSUser{{Name: "u", Password: "shadow"}}, Handshake: inbound.ShadowTLSHandshakeOptions{Dest: decoy.Listener.Addr().String()}}})
		if err != nil {
			t.Fatal(err)
		}
		listenInbound(t, in)
		entry := fmt.Sprintf(`{"type":"ss","server":"127.0.0.1","port":%d,"cipher":"aes-256-gcm","password":"pw"`, port)
		plugin := entry + `,"plugin":"shadow-tls","plugin-opts":{"version":3,"host":"localhost","password":"shadow","skip-cert-verify":true}}`
		request(t, plugin, true)
		request(t, strings.Replace(plugin, "skip-cert-verify", "skip_cert_verify", 1), false)
		request(t, entry+"}", false)
	})
	t.Run("REALITY", func(t *testing.T) {
		port, key := startRealityServer(t, "trojan", `{"clients":[{"password":"pw"}]}`, `"network":"tcp"`)
		entry := fmt.Sprintf(`{"type":"trojan","server":"127.0.0.1","port":%d,"sni":%q,"password":"pw","client-fingerprint":"chrome"`, port, realityServerName)
		links := []string{document(entry + fmt.Sprintf(`,"reality-opts":{"public-key":%q}}`, key)), document(entry + "}")}
		// A new REALITY server measures its decoy for five seconds.
		results := pinger.Measure(pinger.Request{Engine: "mihomo", Links: links, ProbeURL: echo.URL, TimeoutMs: 15000})
		if len(results) != 2 || !results[0].Alive || results[1].Alive {
			t.Fatal("expected only the REALITY client to reach the echo")
		}
	})
	t.Run("ping", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		link := document(fmt.Sprintf(`{"type":"hysteria2","server":"later.test","port":443,"password":"pw"},{"type":"socks5","server":"127.0.0.1","port":%d}`, l.Addr().(*net.TCPAddr).Port))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			pinger.MeasureWithResults(ctx, pinger.Request{Engine: "mihomo", Links: []string{link}, ProbeURL: echo.URL}, nil, nil)
		}()
		l.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
		conn, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("ping ignored cancellation")
		}
		conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("ping retained its socket")
		}
	})
	t.Run("pool", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		_, port := startSocksServer(t)
		good := fmt.Sprintf("socks5://%s:%s@127.0.0.1:%d#good", testProxyUser, testProtocolPassword, port)
		silent := document(fmt.Sprintf(`{"type":"ss","server":"exit.test","port":443,"cipher":"aes-256-gcm","password":"pw"},{"type":"socks5","server":"127.0.0.1","port":%d}`, l.Addr().(*net.TCPAddr).Port))
		core.Initialize()
		ev := captureEvents(t)
		start := time.Now()
		local := startEngineInProxyMode(t, "mihomo", strings.Join([]string{silent, good, silent}, "\n"), map[string]string{"probeUrl": echo.URL, "ipv4EchoUrl": echo.URL, "disableIPv6": "1"}, nil)
		ev.waitFor(t, core.EngineConnected, 3*time.Second)
		if time.Since(start) > 3*time.Second {
			t.Fatal("session waited on silent relays")
		}
		fetchOnce(t, socksDialer(t, local), echo.URL, len("through mihomo"))
	})
	t.Run("chain", func(t *testing.T) {
		first, p1 := startSocksServer(t)
		exit, p2 := startSocksServer(t)
		entry := func(port int) string {
			return fmt.Sprintf(`{"type":"socks5","server":"127.0.0.1","port":%d,"username":%q,"password":%q}`, port, testProxyUser, testProtocolPassword)
		}
		assertSessionThrough(t, protocolSession{
			engine: "mihomo", pingEngine: "mihomo", protocol: "socks", port: p2, name: "exit", reached: exit.reached,
			link: document(entry(p2) + "," + entry(p1)), wrongCredentialLink: document(entry(p2) + "," + entry(freePort(t))),
		})
		if first.reached(p2) < 2 {
			t.Fatal("exit was not reached through first hop")
		}

	})
}
