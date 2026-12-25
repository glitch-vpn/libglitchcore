//go:build !no_mihomo

package mihomoconfig

import (
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/ca"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func stored(items string) string {
	return "mihomo://" + base64.RawURLEncoding.EncodeToString([]byte("["+items+"]")) + "#exit"
}

const docServer = `"server":"127.0.0.1","port":"0x1bb"`
const docUser = `"uuid":"11111111-1111-4111-8111-111111111111"`

func TestDocumentServers(t *testing.T) {
	for protocol, settings := range map[string]string{
		"socks5":    `"username":12345`,
		"trojan":    `"password":"pw"`,
		"vless":     docUser + `,"network":"xhttp","xhttp-opts":{"path":"/test"}`,
		"vmess":     docUser + `,"cipher":"auto","alterId":0,"network":"ws"`,
		"ss":        `"cipher":"aes-256-gcm","password":"pw"`,
		"ssr":       `"cipher":"aes-256-cfb","password":"pw","protocol":"origin","obfs":"plain"`,
		"hysteria2": `"password":"pw"`,
		"tuic":      docUser + `,"password":"pw"`,
		"anytls":    `"password":"pw"`,
		"mieru":     `"transport":"UDP","username":"u","password":"pw"`,
	} {
		t.Run(protocol, func(t *testing.T) {
			link := stored(fmt.Sprintf(`{"type":%q,%s,%s,"UDP":false,"TFO":true,"unknown":9007199254740993,"other":1e5,"Interface_Name":"x","ROUTING_MARK":7,"ip-stack":"x","smux":{"enabled":false,"brutal_opts":{"enabled":true}}}`, protocol, docServer, settings))
			if later, err := CheckLink(link, ""); err != nil || !later {
				t.Fatalf("check: %t %v", later, err)
			}
			raw, _, err := buildRaw([]string{link}, Inbound{MixedPort: 7890}, Options{}, routing.Profile{})
			if err != nil {
				t.Fatal(err)
			}
			p := proxyNamed(t, raw.Proxy, "exit")
			if p["type"] != protocol || p["udp"] != true || p["tfo"] != true || p["unknown"] != int64(9007199254740993) || p["other"] != float64(100000) || len(p["smux"].(map[string]any)) != 1 {
				t.Fatal("lost server options")
			}
			if timeout, set := p["handshake-timeout"]; set != (protocol == "hysteria2") || set && timeout != 10 {
				t.Errorf("handshake timeout %v", timeout)
			}
			for k := range p {
				if strings.Contains(strings.ToLower(k), "interface") || strings.Contains(strings.ToLower(k), "routing") || k == "ip-stack" {
					t.Fatal("device option retained")
				}
			}
		})
	}
}

func TestDocumentGate(t *testing.T) {
	for _, tc := range []struct{ entry, detail string }{
		{`"type":"http"`, "HTTP"},
		{`"type":"direct"`, "type"},
		{`"type":"socks5","nested":[{"CERTIFICATE":"secret"}]`, "certificate"},
		{`"type":"socks5","private_Key":"secret"`, "certificate"},
		{`"type":"socks5","listeners":[]`, "listeners"},
		{`"type":"socks5","proxy-providers":{}`, "proxy-providers"},
		{`"type":"socks5","dialer_proxy":"secret"`, "document"},
		{`"type":"vmess","network":"xhttp"`, "network"},
		{`"type":"ss","plugin":"secret"`, "plugin"},
		{`"type":"hysteria","auth-str":"secret"`, "Hysteria version 1"},
		{`"type":"hysteria2","Realm_Opts":{"enable":true}`, "realm-opts"},
		{`"type":"vmess","TLSMirror-opts":{"enable":true}`, "tlsmirror-opts"},
		{`"type":"tuic","congestion-controller":"secret"`, "congestion-controller"},
		{`"type":"vless","network":"grpc","grpc-opts":{"authority":"secret"}`, "authority"},
		{`"type":"vless","network":"xhttp","xhttp_opts":{"x_padding_bytes":"1-4294967297"}`, "x-padding-bytes"},
		{`"type":"ss","plugin":"kcptun","plugin-opts":{"conn":4294967297}`, "kcptun"},
		{`"type":"vless","tls":true,"reality-opts":{"public-key":"secret","pqv":"secret"}`, "pqv"},
		{`"type":"anytls","min-idle-session":-1`, "min-idle-session"},
	} {
		link := stored("{" + docServer + "," + tc.entry + "}")
		_, err := CheckLink(link, "")
		if err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(linkverdict.From(false, err).Detail, tc.detail) {
			t.Errorf("want safe refusal for %s, got %v", tc.detail, err)
		}
		if _, err := OpenProxy(link, ""); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("open: %s", tc.detail)
		}
	}
	for _, bad := range []string{`"server":"127.0.0.1","port":4294967297`, `"server":"a/b","port":443`, `"port":1`, `"server":"x","port":0`, `"server":"x","port":1.2`} {
		if _, err := CheckLink(stored(`{"type":"socks5",`+bad+"}"), ""); err == nil {
			t.Error("invalid endpoint accepted")
		}
	}
	cert, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckLink(stored(fmt.Sprintf(`{"type":"socks5",%s,"tls":true,"certificate":%q,"private-key":%q}`, docServer, cert, key)), ""); err != nil {
		t.Fatal(err)
	}
}

func TestDocumentChain(t *testing.T) {
	link := stored(`{"type":"socks5","server":"127.0.0.2","port":1},{"type":"socks5","server":"127.0.0.1","port":2}`)
	prof := namedProfile(routing.Route{To: "s2"}, routing.Route{To: "g1"}, routing.Route{To: "c1"})
	prof.Targets.Servers[1].Link = link
	raw, _, err := buildRaw([]string{namedPoolLink, link}, Inbound{MixedPort: 7890}, Options{Strategy: "fallback"}, prof)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"exit", "rt-s2", "rg-g1-1", "rc-c1-1"} {
		p := proxyNamed(t, raw.Proxy, name)
		via, _ := p["dialer-proxy"].(string)
		hop := proxyNamed(t, raw.Proxy, via)
		if p["server"] != "127.0.0.2" || hop["server"] != "127.0.0.1" || (name == "rc-c1-1" && hop["dialer-proxy"] != "rc-c1-0") {
			t.Error(name)
		}
	}
	if len(raw.ProxyGroup[0]["proxies"].([]string)) != 2 {
		t.Error("dependency in pool")
	}
}

func TestVmess_LinkAndDocumentSendOneCipher(t *testing.T) {
	for named, sent := range map[string]string{
		"none": "auto", "zero": "auto", "aes-128-cfb": "auto", "aes-128-gcm": "aes-128-gcm", " ChaCha20-Poly1305 ": "chacha20-poly1305",
	} {
		for _, link := range []string{
			vmessShared(t, map[string]any{"scy": named, "aid": maxAlterID}),
			stored(`{` + docServer + `,"type":"vmess",` + docUser + `,"alterId":4096,"cipher":"` + named + `"}`),
		} {
			p, err := ProxyMapFromLink(link)
			if err != nil || p["cipher"] != sent {
				t.Errorf("%q is sent as %v, want %s: %v", named, p["cipher"], sent, err)
			}
		}
	}
}

func TestDocumentOptions(t *testing.T) {
	const vless = `"type":"vless",` + docUser
	for _, tc := range []struct{ settings, key string }{
		{vless + `,"fm":{"tcp":[{"type":"header-custom"}]}`, "fm"},
		{`"type":"hysteria2","up":"secret","password":"pw"`, "up"},
		{`"type":"hysteria2","obfs":"secret","password":"pw"`, "obfs"},
		{`"type":"socks5","tls":true,"sni":"other.test"`, "sni"},
		{vless + `,"network":"xhttp","xhttp-opts":{"download-settings":{"network":"grpc"}}`, "network"},
		{`"type":"anytls","password":12,"disable-reuse":"secret"`, "disable-reuse"},
		{`"type":"tuic","uuid":"secret","password":"secret"`, "uuid"},
		{`"type":"ss","password":1,"cipher":"aes-256-gcm","plugin":"kcptun","plugin-opts":{"mode":"secret"}`, "kcptun"},
		{`"type":"ss","password":1,"cipher":"aes-256-gcm","plugin":"v2ray-plugin","plugin-opts":{"mode":"websocket","TLS":true,"PRIVATE-KEY":"secret"}`, "certificate"},
		{vless + `,"network":"xhttp","xhttp-opts":{"sc-max-each-post-bytes":"0-100"}`, "sc-max-each-post-bytes"},
		{vless + `,"network":"xhttp","xhttp-opts":{"session-placement":"secret"}`, "session-placement"},
		{vless + `,"network":"xhttp","xhttp-opts":{"download-settings":{"port":"0x10000"}}`, "port"},
		{vless + `,"network":"xhttp","xhttp-opts":{"download-settings":{"certificate":"secret"}}`, "certificate"},
		{vless + `,"network":"xhttp","xhttp-opts":{"session-table":"abc","session-length":"10-2147483647"}`, "session-length"},
		{vless + `,"tls":true,"network":"ws","reality-opts":{"public-key":"secret"}`, "REALITY"},
		{`"type":"vmess","network":"mkcp"`, "mkcp"},
		{`"type":"vmess","network":"kcp"`, "kcp"},
		{`"type":"vmess","network":"mekya"`, "mekya"},
		{`"type":"vmess","cipher":"aes-256-gcm"`, "cipher"},
		{`"type":"ss","password":1,"cipher":"aes-256-gcm","plugin":"gost-plugin","plugin-opts":{"mode":"websocket"}`, "gost-plugin"},
		{`"type":"vmess","alterId":4097`, "alterid"},
		{vless + `,"tls":true,"ech-opts":{"enable":true,"config":"AAAA"}`, "ECH"},
		{vless + `,"network":"xhttp","tls":true,"xhttp-opts":{"download-settings":{"ech-opts":{"enable":true,"config":"AAAA"}}}`, "ECH"},
		{`"type":"ss","password":1,"cipher":"aes-256-gcm","plugin":"v2ray-plugin","plugin-opts":{"mode":"websocket","tls":true,"ech-opts":{"enable":true,"config":"AAAA"}}`, "ECH"},
		{`"type":"hysteria2","ports":"0-65535"`, "port"},
	} {
		_, err := CheckLink(stored("{"+docServer+","+tc.settings+"}"), "")
		if err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(linkverdict.From(false, err).Detail, tc.key) {
			t.Errorf("want safe refusal for %s, got %v", tc.key, err)
		}
	}
	for _, opts := range []string{
		`"network":"xhttp","xhttp-opts":{"download-settings":{"tls":true,"ECH_OPTS":{"enable":1,"config":""}}}`,
		`"network":"tcp","tls":true,"ech-opts":{"enable":true}`,
	} {
		entry := "{" + docServer + "," + vless + "," + opts + "}"
		if later, err := CheckLink(stored(entry), ""); err != nil || later {
			t.Errorf("ECH single: %t %v", later, err)
		}
		if _, err := CheckLink(stored(entry+`,{"type":"socks5",`+docServer+"}"), ""); err == nil {
			t.Error("ECH lookup behind a hop")
		}
	}
}

func TestDocumentRequestTimeout(t *testing.T) {
	for asked, want := range map[string]string{"5000": "5000", "8000": "8000", "86400000": "8000"} {
		p, err := ProxyMapFromLink(stored(`{"type":"tuic","token":"pw",` + docServer + `,"request-timeout":` + asked + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(p["request-timeout"]); got != want {
			t.Errorf("a request timeout of %s = %s, want %s", asked, got, want)
		}
	}
}

func TestDocumentScalars(t *testing.T) {
	link := stored(`{"type":"vless",` + docUser + `,"server":"example.test","port":443.0,"tls":1,"network":"ws","ws-headers":{"X_Client_ID":7},"n":18446744073709551615,"big":18446744073709551616,"inert":{"notes":"ok"}}`)
	p, err := ProxyMapFromLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if p["n"] != ^uint64(0) || p["big"] != float64(1<<64) || p["port"] != 443 || p["tls"] != true {
		t.Fatal("changed scalar")
	}
	ws, _ := p["ws-opts"].(map[string]any)
	headers, _ := ws["headers"].(map[string]any)
	if headers["X_Client_ID"] != int64(7) {
		t.Fatal("changed header name")
	}
}

func TestDocumentReadsECHAsALink(t *testing.T) {
	for config, want := range map[string]map[string]any{
		testECHList: {"enable": true, "config": testECHList},
		"none":      {"enable": false},
		"true":      {"enable": true},
	} {
		p, err := ProxyMapFromLink(stored(fmt.Sprintf(`{"type":"vless",%s,%s,"tls":true,"ech-opts":{"enable":true,"config":%q}}`, docServer, docUser, config)))
		if err != nil || !reflect.DeepEqual(p["ech-opts"], want) {
			t.Errorf("%.8s: %v, %v", config, p["ech-opts"], err)
		}
	}
}
