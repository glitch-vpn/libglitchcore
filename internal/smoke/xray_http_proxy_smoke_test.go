//go:build integration && !no_xray && !no_mihomo

package smoke

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	xrayCore "github.com/xtls/xray-core/core"
)

func TestSmoke_HTTPProxy(t *testing.T) {
	t.Run("http", func(t *testing.T) {
		server, port, _ := startHTTPProxyServer(t, false)
		addr := "@127.0.0.1:" + strconv.Itoa(port)
		assertSessionThrough(t, protocolSession{
			engine: "xray", link: "http://" + base64Login(testProtocolPassword) + addr + "#HTTP%20Smoke",
			protocol: "http", port: port, name: "HTTP Smoke",
			wrongCredentialLink: "http://" + base64Login("wrong") + addr, pingEngine: "xray", reached: server.reached,
		})
	})
	t.Run("https", func(t *testing.T) {
		server, port, pin := startHTTPProxyServer(t, true)
		link := func(password string) string {
			return "https://" + testProxyUser + ":" + password + "@127.0.0.1:" + strconv.Itoa(port) + "?sni=localhost&pcs=" + pin + "#HTTPS%20Smoke"
		}
		assertSessionThrough(t, protocolSession{
			engine: "xray", link: link(testProtocolPassword), protocol: "http", port: port, name: "HTTPS Smoke",
			wrongCredentialLink: link("wrong"), pingEngine: "xray", reached: server.reached,
		})
	})
}

func TestSmoke_XrayManagedProxySockets(t *testing.T) {
	t.Run("SOCKS", func(t *testing.T) {
		_, port := startSocksServer(t)
		assertManagedXrayExit(t, "socks5://"+base64Login(testProtocolPassword)+"@entry.test:"+strconv.Itoa(port), port, nil)
	})
	t.Run("HTTP", func(t *testing.T) {
		_, port, _ := startHTTPProxyServer(t, false)
		assertManagedXrayExit(t, "http://"+base64Login(testProtocolPassword)+"@entry.test:"+strconv.Itoa(port), port, nil)
	})
	t.Run("HTTPS", func(t *testing.T) {
		_, port, pin := startHTTPProxyServer(t, true)
		link := "https://" + testProxyUser + ":" + testProtocolPassword + "@entry.test:" + strconv.Itoa(port) + "?sni=localhost&pcs="
		assertManagedXrayExit(t, link+pin, port, nil)
		assertManagedXrayExit(t, link+strings.Repeat("0", len(pin)), port, owntraffic.Identity)
	})
}

func TestSmoke_XrayManagedShadowsocksAndTrojan(t *testing.T) {
	start := func(t *testing.T, protocol, settings, stream string) int {
		t.Helper()
		port := freePort(t)
		config := fmt.Sprintf(`{
			"log":{"loglevel":"none"},
			"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":%q,"settings":%s,"streamSettings":%s}],
			"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]
		}`, port, protocol, settings, stream)
		inst, err := xrayCore.StartInstance("json", []byte(config))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = inst.Close() })
		return port
	}
	t.Run("Shadowsocks", func(t *testing.T) {
		settings := fmt.Sprintf(`{"method":"chacha20-ietf-poly1305","password":%q,"network":"tcp"}`, testProtocolPassword)
		port := start(t, "shadowsocks", settings, `{}`)
		link := fmt.Sprintf("ss://chacha20-ietf-poly1305:%s@entry.test:%d", testProtocolPassword, port)
		assertManagedXrayExit(t, link, port, nil)
	})
	t.Run("Trojan", func(t *testing.T) {
		cert, key, pin := managedSelfSignedCert(t, "entry.test", "cert.test")
		stream := fmt.Sprintf(`{"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)
		settings := fmt.Sprintf(`{"clients":[{"password":%q}]}`, testProtocolPassword)
		port := start(t, "trojan", settings, stream)
		link := fmt.Sprintf("trojan://%s@entry.test:%d?pcs=", testProtocolPassword, port)
		assertManagedXrayExitWithSNI(t, link+pin, port, "entry.test", nil)
		assertManagedXrayExitWithSNI(t, link+pin+"&sni=cert.test", port, "cert.test", nil)
		assertManagedXrayExitWithSNI(t, link+strings.Repeat("0", len(pin)), port, "entry.test", owntraffic.Identity)
	})
}

// An https proxy whose certificate is self-signed answers no ping without its
// pin, nor with another one.
func TestSmoke_HTTPSProxyChecksTheCertificate(t *testing.T) {
	_, port, pin := startHTTPProxyServer(t, true)
	echo := echoBody(t, "198.51.100.48")
	base := "https://" + testProxyUser + ":" + testProtocolPassword + "@127.0.0.1:" + strconv.Itoa(port) + "?sni=localhost"
	wrongPin := strings.Repeat("0", len(pin))
	results := pinger.Measure(pinger.Request{
		Engine:    "xray",
		Links:     []string{base + "&pcs=" + pin, base, base + "&pcs=" + wrongPin},
		ProbeURL:  echo.URL,
		TimeoutMs: 5000,
	})
	if !results[0].Alive {
		t.Fatalf("the pinned link answered no ping: %+v", results[0])
	}
	for _, r := range results[1:] {
		if r.Alive {
			t.Fatalf("link %d reached the proxy without its certificate's pin: %+v", r.Index, r)
		}
	}
}
