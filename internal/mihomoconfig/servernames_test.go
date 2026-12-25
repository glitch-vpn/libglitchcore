package mihomoconfig

import (
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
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

func TestTunnelKeysAreTheSameHoweverTheLinkIsWritten(t *testing.T) {
	const private, public = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	ini := "[Interface]\nPrivateKey = " + private + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + public + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n"
	link := "wireguard://" + url.QueryEscape(private) + "@home.test:51820?publickey=" + url.QueryEscape(public) + "&address=10.0.0.2/32#home"
	fromINI, fromLink := TunnelKeys(ini), TunnelKeys(link)
	if len(fromINI) != 1 || !slices.Equal(fromINI, fromLink) {
		t.Errorf("%q and %q", fromINI, fromLink)
	}
	if other := TunnelKeys(strings.Replace(ini, public, private, 1)); slices.Equal(other, fromINI) {
		t.Error("another server's tunnel has the same keys")
	}
	if keys := TunnelKeys("trojan://pw@home.test:443"); keys != nil {
		t.Errorf("trojan has %q", keys)
	}
}
