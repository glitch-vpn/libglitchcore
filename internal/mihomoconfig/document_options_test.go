//go:build !no_mihomo

package mihomoconfig

import (
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestDocumentTransport(t *testing.T) {
	const vless = `{"type":"vless",` + docServer + "," + docUser
	for _, network := range []string{"raw", "tcp"} {
		if _, err := CheckLink(stored(vless+`,"network":"`+network+`"}`), ""); err != nil {
			t.Errorf("%s: %v", network, err)
		}
	}
	for _, ports := range []string{"20000-30000, 40000", "20000 - 30000 / 40000"} {
		p, err := ProxyMapFromLink(stored(`{"type":"hysteria2",` + docServer + `,"password":"pw","ports":"` + ports + `"}`))
		if err != nil || p["ports"] != ports {
			t.Errorf("ports %q: %v", ports, err)
		}
	}
	const upload = vless + `,"network":"xhttp","tls":true,"reality-opts":{"public-key":"gdtgDEXry6dpwsJIyDnd6qVxUDMk9jRAthZnqHyDIUI"},"xhttp-opts":{"download-settings":{`
	for _, override := range []string{"", `"reality-opts":{}`, `"reality-opts":{"public-key":""}`} {
		p, err := ProxyMapFromLink(stored(upload + override + "}}}"))
		if err != nil {
			t.Fatal(err)
		}
		ds := object(object(p["xhttp-opts"])["download-settings"])
		reality := object(ds["reality-opts"])
		if reality == nil || (textOption(reality["public-key"]) == "") != (override != "") {
			t.Error("download lost explicit REALITY override or inheritance")
		}
	}
}

func TestDocumentVision(t *testing.T) {
	for _, flow := range []string{"xtls-rprx-vision", "xtls-rprx-vision-udp443"} {
		for _, link := range []string{stored(`{"type":"vless",` + docServer + "," + docUser + `,"flow":"` + flow + `","encryption":"none"}`), "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443?flow=" + flow} {
			if _, err := CheckLink(link, ""); err == nil {
				t.Error("carried Vision without TLS or encryption")
			}
			if _, err := ProxyMapFromLink(link); err == nil {
				t.Error("built Vision without TLS or encryption")
			}
		}
	}
}

func TestDocumentPlugins(t *testing.T) {
	const ss = `{"type":"ss",` + docServer + `,"cipher":"aes-256-gcm","password":"pw","plugin":`
	link := stored(ss + `"kcptun","plugin-opts":{"keepalive":1}}`)
	if _, err := CheckLink(link, ""); err == nil || !strings.Contains(linkverdict.From(false, err).Detail, "kcptun") {
		t.Error("missing kcptun refusal")
	}
	if p, err := OpenProxy(link, ""); err == nil {
		p.Close()
		t.Error("ping opened kcptun")
	}
	if _, _, err := buildRaw([]string{link}, Inbound{MixedPort: 7890}, Options{}, routing.Profile{}); err == nil {
		t.Error("session accepted kcptun")
	}
	for _, key := range []string{"skip_cert_verify", "SKIP-CERT-VERIFY"} {
		p, err := ProxyMapFromLink(stored(ss + `"v2ray-plugin","plugin-opts":{"mode":"websocket","tls":true,"` + key + `":true,"ech-opts":{"query_server_name":"ignored"}}}`))
		if err != nil {
			t.Fatal(err)
		}
		opts := object(p["plugin-opts"])
		if (opts["skip-cert-verify"] == true) != (key == "SKIP-CERT-VERIFY") || object(opts["ech-opts"])["query-server-name"] != nil {
			t.Error("plugin option interpreted differently from the obfs decoder")
		}
	}
}

func TestDocumentPrivateKeyLimit(t *testing.T) {
	for _, typ := range []string{"RSA PRIVATE KEY", "PRIVATE KEY"} {
		key := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: make([]byte, 8193)})
		link := stored(fmt.Sprintf(`{"type":"socks5",%s,"certificate":"secret","private-key":%q}`, docServer, key))
		_, err := CheckLink(link, "")
		if err == nil || !strings.Contains(linkverdict.From(false, err).Detail, "size") {
			t.Error("oversized key reached TLS parser")
		}
	}
}
