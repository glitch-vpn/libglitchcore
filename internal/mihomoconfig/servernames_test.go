package mihomoconfig

import (
	"maps"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestServerNames_WhichProveThemselves(t *testing.T) {
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	for link, want := range map[string]bool{
		"hysteria2://pw@one.example:443":                                     true,
		"hysteria2://pw@one.example:443?insecure=1":                          false,
		"hysteria2://pw@one.example:443?insecure=1&pinSHA256=" + testCertPin: true,
		"trojan://pw@one.example:443":                                        true,
		"trojan://pw@one.example:443?allowInsecure=1":                        false,
		"anytls://pw@one.example:443":                                        true,
		"tuic://" + id + ":pw@one.example:443":                               true,
		"vless://" + id + "@one.example:443?security=tls":                    true,
		"vless://" + id + "@one.example:80":                                  false,
		"ss://aes-256-gcm:pw@one.example:8388":                               true,
		"socks5://user:pw@one.example:1080":                                  false,
	} {
		raw, _, err := buildRaw([]string{link}, Inbound{MixedPort: 1080}, Options{}, routing.Profile{})
		if err != nil {
			t.Errorf("%s: %v", link, err)
			continue
		}
		if got := ServerNames(raw.Proxy); !maps.Equal(got, map[string]bool{"one.example": want}) {
			t.Errorf("%s: %v, want %v", link, got, want)
		}
	}
}

func TestServerNames_OneProxyInTheClearSpeaksForItsName(t *testing.T) {
	proven := map[string]any{"type": "trojan", "server": "one.example"}
	clear := map[string]any{"type": "socks5", "server": "one.example"}
	wireguard := map[string]any{"type": "wireguard", "server": "192.0.2.1", "peers": []map[string]any{{"server": "peer.example"}}}
	got := ServerNames([]map[string]any{proven, clear, proven, wireguard})
	if want := map[string]bool{"one.example": false, "peer.example": true}; !maps.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}
