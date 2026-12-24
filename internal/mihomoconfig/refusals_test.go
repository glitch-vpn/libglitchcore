package mihomoconfig

import (
	"net/url"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

func TestVLESSHTTPTransports(t *testing.T) {
	const base = "vless://" + testUUID + "@server.example:443?host=a.example,b.example&path=%2Fx&"
	for _, query := range []string{"type=tcp&headerType=http", "type=raw&headerType=http", "headerType=http", "type=http"} {
		p, err := ProxyMapFromLink(base + query)
		if err != nil {
			t.Fatal(err)
		}
		wantFields(t, p, map[string]any{
			"network":   "http",
			"http-opts": map[string]any{"path": []string{"/x"}, "headers": map[string]any{"Host": []string{"a.example", "b.example"}}},
		})
	}
	for _, query := range []string{"type=h2", "type=http&security=tls&encryption=none"} {
		p, err := ProxyMapFromLink(base + query)
		if err != nil {
			t.Fatal(err)
		}
		wantFields(t, p, map[string]any{
			"network": "h2",
			"h2-opts": map[string]any{"path": "/x", "host": []string{"a.example", "b.example"}},
		})
	}
	for _, security := range []string{"tls", "reality&fp=chrome&pbk=" + trojanRealityPublicKey} {
		testVLESSHTTPOver(t, "vless://"+testUUID+"@server.example:443?type=http&security="+security)
	}
}

func testVLESSHTTPOver(t *testing.T, link string) {
	t.Helper()
	for query, network := range map[string]string{
		"":                                  "h2",
		"&encryption=none&sni=edge.example": "http",
		"&encryption=none&mode=multi":       "h2",
		"&encryption=none&headerType=none":  "h2",
	} {
		p, err := ProxyMapFromLink(link + query)
		if err != nil || p["network"] != network {
			t.Errorf("%s: want %s", query, network)
		}
	}
}

func TestRefuseSettingsMihomoCannotSend(t *testing.T) {
	const v = "vless://" + testUUID + "@server.example:443?"
	const vm = "vmess://" + testUUID + "@server.example:443?"
	const tr = "trojan://fixture@server.example:443?"
	const mask = "&fm=" + `{"udp":[{"type":"salamander","settings":{"password":"fixture-secret"}}]}`
	const tcp = `&fm={"tcp":[{"type":"fragment"},{"type":"header-custom"}]}`
	const quic = `&fm={"quicParams":{"congestion":"force-brutal"}}`
	const h3 = v + "type=xhttp&security=tls&alpn=h3"
	const hy = "hy2://fixture@server.example:443?obfs=salamander&obfs-password=fixture-secret"
	const tuic = "tuic://" + testUUID + ":fixture@server.example:443?"
	for name, link := range map[string]string{
		"tcp header":         v + "headerType=other",
		"mask":               v + tcp,
		"broken mask":        v + "fm=fixture-secret",
		"trojan":             tr + tcp,
		"vmess":              vm + tcp,
		"ss":                 "ss://aes-256-gcm:fixture@server.example:443?" + tcp,
		"ss udp":             "ss://aes-256-gcm:fixture@server.example:443?type=tcp" + mask,
		"h3 udp":             h3 + mask,
		"tuic udp":           tuic + mask,
		"different password": "hysteria2://fixture@server.example:443?obfs=salamander&obfs-password=other" + mask,
		"repeated":           hy + `&fm={"udp":[{"type":"salamander","settings":{"password":"fixture-secret"}},{"type":"salamander","settings":{"password":"fixture-secret"}}]}`,
		"wrong port":         v + "type=grpc&security=tls&sni=edge.example&authority=edge.example:444",
		"wireguard":          "wg://" + url.QueryEscape(wgPrivateKey) + "@server.example:51820?publickey=" + url.QueryEscape(wgPublicKey) + "&address=10.0.0.2/32" + mask,
		"pqv":                tr + "security=reality&fp=chrome&pbk=" + trojanRealityPublicKey + "&pqv=fixture-secret",
		"grpc":               tr + "type=grpc&authority=fixture-secret",
		"vmess grpc":         vm + "type=grpc&security=tls&sni=a.example&authority=fixture-secret",
		"vmess json":         vmessShared(t, map[string]any{"net": "grpc", "host": "fixture-secret", "tls": "tls", "sni": "a.example"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ProxyMapFromLink(link)
			if err == nil || strings.Contains(err.Error(), "fixture-secret") || linkverdict.From(false, err).Code != linkverdict.Unsupported {
				t.Fatal("want a refusal without the setting's value")
			}
		})
	}
	for name, link := range map[string]string{
		"plain pqv":            v + "pqv=AAAA",
		"tls pqv":              tr + "security=tls&pqv=abc",
		"udp on tcp":           v + "security=tls" + mask,
		"inactive udp":         v + `fm={"udp":"unused","quicParams":"unused"}`,
		"inactive tcp":         h3 + `&fm={"tcp":"unused"}`,
		"first fm":             v + "fm=%7B%7D" + tcp,
		"blank fm":             v + "fm=%20",
		"trojan udp":           tr + mask,
		"vmess udp":            vm + mask,
		"ss optional masks":    "ss://aes-256-gcm:fixture@server.example:443?" + `fm={"tcp":[{"type":"fragment"}],"udp":[{"type":"noise"}],"quicParams":{"congestion":"bbr"}}`,
		"tuic tcp":             tuic + tcp,
		"h3 tcp":               h3 + tcp,
		"h2 quic":              v + "security=tls&type=xhttp&alpn=h2,h3" + quic,
		"quic params":          h3 + quic,
		"hopping":              hy + `&fm={"udp":[{"type":"salamander","settings":{"password":"fixture-secret"}},{"type":"udphop"}]}`,
		"h3 hopping":           h3 + `&fm={"udp":[{"type":"udphop"}]}`,
		"listener's filter":    v + `fm={"tcp":[{"type":"filter"}]}`,
		"PHP's empty objects":  v + `fm=[]`,
		"PHP's empty lists":    h3 + `&fm={"udp":{},"quicParams":[]}`,
		"gecko":                hy + `&fm={"udp":[{"type":"salamander","settings":{"password":"fixture-secret","packetSize":"512-1200"}}]}`,
		"duplicate salamander": hy + mask,
		"no packet sizing":     hy + `&fm={"udp":[{"type":"salamander","settings":{"password":"fixture-secret","packetSize":0}}]}`,
		"noise":                hy + `&fm={"udp":[{"type":"noise"}]}`,
		"legacy":               v + "security=tls&fragment=10-20,10-20,tlshello&noises=rand,10-20,1",
		"no hello":             v + `fm={"TCP":[{"type":"fragment","settings":{"packets":"tlshello"}}]}`,
		"fragment":             tr + `fm={"tcp":[{"type":"fragment"}]}`,
		"sni and port":         tr + "type=grpc&sni=edge.example&authority=Edge.Example:443",
		"address":              v + "type=grpc&authority=server.example",
		"ipv6":                 "vless://" + testUUID + "@[::1]:443?type=grpc&authority=[::1]",
		"json address":         vmessShared(t, map[string]any{"net": "grpc", "tls": "tls", "host": "203.0.113.5"}),
		"empty lists":          v + `fm={"tcp":[],"udp":null,"quicParams":{}}`,
		"remark":               v + "type=tcp#name?pqv=unused",
		"multi":                v + "type=grpc&security=tls&mode=multi&sni=a.example&authority=a.example",
		"default":              v + "type=grpc&authority=server.example:443",
		"trojan default":       tr + "type=grpc&authority=server.example",
		"other transport":      vm + "type=ws&authority=unused",
	} {
		if _, err := ProxyMapFromLink(link); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTUICRelayModeAlias(t *testing.T) {
	p, err := ProxyMapFromLink("tuic://" + testUUID + ":fixture@server.example:443?udp-relay-mode=quic")
	if err != nil || p["udp-relay-mode"] != "quic" {
		t.Fatal("missing TUIC UDP relay mode")
	}
}
