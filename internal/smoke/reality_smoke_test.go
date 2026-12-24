//go:build integration && !no_xray

package smoke

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const realityServerName = "reality.test"

// startRealityServer runs the pinned Xray's REALITY inbound and returns its
// port and public key.
func startRealityServer(t *testing.T, protocol, settings, transport string) (int, string) {
	t.Helper()
	decoy := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(decoy.Close)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stream := fmt.Sprintf(`{%s,"security":"reality","realitySettings":{"dest":%q,"serverNames":[%q],"privateKey":%q,"shortIds":[""]}}`,
		transport, decoy.Listener.Addr(), realityServerName, base64.RawURLEncoding.EncodeToString(key.Bytes()))
	return startXrayManagedInbound(t, protocol, settings, stream),
		base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

func TestSmoke_RealityFingerprints(t *testing.T) {
	const (
		trojanPassword = "reality-trojan-fixture-password"
		exitIP         = "198.51.100.57"
	)
	vlessSettings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
	tcpPort, tcpKey := startRealityServer(t, "vless", vlessSettings, `"network":"tcp"`)
	xhttpPort, xhttpKey := startRealityServer(t, "vless", vlessSettings, `"network":"xhttp","xhttpSettings":{"path":"/xh"}`)
	trojanPort, trojanKey := startRealityServer(t, "trojan", fmt.Sprintf(`{"clients":[{"password":%q}]}`, trojanPassword), `"network":"tcp"`)
	echo := echoBody(t, exitIP)

	vless := func(fingerprint string) string {
		return fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=reality&sni=%s&pbk=%s&fp=%s",
			testUUID, tcpPort, realityServerName, tcpKey, fingerprint)
	}
	xhttpDownload := func(fingerprint string) string {
		extra := fmt.Sprintf(`{"downloadSettings":{"address":"127.0.0.1","port":%d,"network":"xhttp","security":"reality",
			"realitySettings":{"serverName":%q,"publicKey":%q,"fingerprint":%q},"xhttpSettings":{"path":"/xh"}}}`,
			xhttpPort, realityServerName, xhttpKey, fingerprint)
		return fmt.Sprintf("vless://%s@127.0.0.1:%d?type=xhttp&path=/xh&mode=packet-up&security=reality&sni=%s&pbk=%s&fp=chrome&extra=%s",
			testUUID, xhttpPort, realityServerName, xhttpKey, url.QueryEscape(extra))
	}
	engineOnly := map[string][]string{
		"xray":   {"randomizednoalpn", "hellochrome_120"},
		"mihomo": {"chrome120", "firefox120", "safari16", "chrome_pq"},
	}

	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			fingerprints := append([]string{"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"},
				engineOnly[engine]...)
			var names, links []string
			for _, fingerprint := range fingerprints {
				names = append(names, fingerprint)
				links = append(links, vless(fingerprint))
			}
			names = append(names, "XHTTP download chrome", "XHTTP download ios", "Trojan ios")
			links = append(links, xhttpDownload("chrome"), xhttpDownload("ios"),
				fmt.Sprintf("trojan://%s@127.0.0.1:%d?security=reality&sni=%s&pbk=%s&fp=ios",
					trojanPassword, trojanPort, realityServerName, trojanKey))
			// A fresh server holds its clients for 5 seconds while it measures the decoy.
			request := pinger.Request{Engine: engine, Links: links, ProbeURL: echo.URL, TimeoutMs: 20000}
			for _, result := range core.MeasurePings(request) {
				if !result.Alive || result.Engine != engine {
					t.Errorf("%s: %+v", names[result.Index], result)
				}
			}
		})
		t.Run(engine+" session fingerprint", func(t *testing.T) {
			core.Initialize()
			events := captureEvents(t)
			startEngineInProxyMode(t, engine, vless("chrome"), map[string]string{
				"fingerprint": "ios", "probeUrl": echo.URL, "ipv4EchoUrl": echo.URL, "disableIPv6": "1",
			}, nil)
			if exit := events.waitFor(t, core.IPEvent, 30*time.Second); !strings.Contains(exit, exitIP) {
				t.Fatalf("no exit through the server: %s", exit)
			}
		})
	}
}
