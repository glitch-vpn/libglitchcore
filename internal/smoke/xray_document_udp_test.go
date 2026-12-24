//go:build integration && !no_xray && !no_mihomo

package smoke

import (
	"fmt"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestSmoke_XrayDocumentDatagrams(t *testing.T) {
	ping := func(t *testing.T, item, url string) {
		t.Helper()
		link, err := documentlink.Encode(documentlink.Xray, "", []byte("["+item+"]"))
		if err != nil {
			t.Fatal(err)
		}
		results := pinger.Measure(pinger.Request{Engine: "xray", Links: []string{link}, ProbeURL: url, TimeoutMs: 4000})
		if len(results) != 1 || !results[0].Alive {
			t.Fatal("document ping failed")
		}
	}
	t.Run("WireGuard", func(t *testing.T) {
		pub, priv, port := startWireGuardPeer(t, "through", "")
		item := fmt.Sprintf(`{"protocol":"wireguard","settings":{"address":["10.66.0.2/32"],"secretKey":%q,"peers":[{"publicKey":%q,"endpoint":"127.0.0.1:%d"}]}}`, priv.base64(), pub.base64(), port)
		ping(t, item, "http://"+awgServerAddr+"/")
	})
	t.Run("Hysteria2", func(t *testing.T) {
		cert, key, pin := managedSelfSignedCert(t, "entry.test")
		stream := fmt.Sprintf(`{"network":"hysteria","security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":[%q],"key":[%q]}]},"hysteriaSettings":{"version":2}}`, cert, key)
		port := startXrayManagedInbound(t, "hysteria", `{"version":2,"clients":[{"auth":"test"}]}`, stream)
		item := fmt.Sprintf(`{"protocol":"hysteria","settings":{"version":2,"address":"127.0.0.1","port":%d},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"alpn":["h3"],"serverName":"entry.test","pinnedPeerCertSha256":%q},"hysteriaSettings":{"version":2,"auth":"test"}}}`, port, pin)
		ping(t, item, echoBody(t, "through").URL)
	})
}
