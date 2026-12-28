//go:build !no_xray && !no_mihomo

package pinger

import (
	"net/url"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
)

func TestALinkInTheClearIsKnown(t *testing.T) {
	const id = "11111111-1111-1111-1111-111111111111"
	document := func(scheme, payload string) string {
		link, err := documentlink.Encode(scheme, "", []byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		return link
	}
	split := func(scheme, security, download string) string {
		return scheme + "@192.0.2.1:443?type=xhttp&mode=packet-up&sni=a.test&security=" + security + "&extra=" +
			url.QueryEscape(`{"downloadSettings":{"address":"192.0.2.3","port":443,"network":"xhttp"`+download+`}}`)
	}
	const secured = `,"security":"tls","tlsSettings":{"serverName":"a.test"}`
	encrypted := "&encryption=mlkem768x25519plus.native.0rtt." + strings.Repeat("A", 43)
	for name, c := range map[string]struct {
		link  string
		clear bool
	}{
		"socks5":                            {"socks5://u:p@192.0.2.1:1080", true},
		"socks, spaced":                     {" SOCKS://192.0.2.1:1080 ", true},
		"http":                              {"http://u:p@192.0.2.1:8080", true},
		"https":                             {"https://u:p@192.0.2.1:8443", false},
		"vless to a public server":          {"vless://" + id + "@8.8.8.8:443?type=tcp&security=none", true},
		"vless at home":                     {"vless://" + id + "@192.168.1.7:443?type=tcp", true},
		"vless by name":                     {"vless://" + id + "@server.test:443?type=ws", true},
		"vless over TLS":                    {"vless://" + id + "@192.0.2.1:443?type=tcp&security=tls&sni=a.test", false},
		"trojan":                            {"trojan://pw@192.0.2.1:443?sni=a.test", false},
		"shadowsocks":                       {"ss://YWVzLTI1Ni1nY206cHc=@192.0.2.1:443", false},
		"shadowsocks with none":             {"ss://bm9uZTpwdw==@192.0.2.1:443", true},
		"hysteria2":                         {"hysteria2://pw@192.0.2.1:443?sni=a.test", false},
		"tuic":                              {"tuic://" + id + ":pw@192.0.2.1:443?sni=a.test", false},
		"xray socks":                        {document(documentlink.Xray, `[{"protocol":"socks","settings":{"servers":[{"address":"192.0.2.1","port":1080}]}}]`), true},
		"mihomo socks":                      {document(documentlink.Mihomo, `[{"type":"socks5","server":"192.0.2.1","port":1080}]`), true},
		"mihomo socks over TLS":             {document(documentlink.Mihomo, `[{"type":"socks5","server":"192.0.2.1","port":1080,"tls":true}]`), false},
		"mihomo vless":                      {document(documentlink.Mihomo, `[{"type":"vless","server":"192.0.2.1","port":443,"uuid":"`+id+`"}]`), true},
		"mihomo ssr with none":              {document(documentlink.Mihomo, `[{"type":"ssr","server":"192.0.2.1","port":443,"cipher":"none","password":"pw","obfs":"plain","protocol":"origin"}]`), true},
		"a socks relay before TLS":          {document(documentlink.Mihomo, `[{"type":"trojan","server":"192.0.2.2","port":443,"password":"pw"},{"type":"socks5","server":"192.0.2.1","port":1080}]`), false},
		"a socks server behind TLS":         {document(documentlink.Mihomo, `[{"type":"socks5","server":"192.0.2.2","port":1080},{"type":"trojan","server":"192.0.2.1","port":443,"password":"pw"}]`), true},
		"trojan with a clear download":      {split("trojan://pw", "tls", `,"security":"none"`), true},
		"trojan with a plain download":      {split("trojan://pw", "tls", ""), true},
		"trojan with a download over TLS":   {split("trojan://pw", "tls", secured), false},
		"vless with a clear download":       {split("vless://"+id, "tls", `,"security":"none"`), true},
		"vless with a download over TLS":    {split("vless://"+id, "tls", secured), false},
		"vless encrypted in itself":         {split("vless://"+id, "tls", `,"security":"none"`) + encrypted, false},
		"xray document, clear download":     {document(documentlink.Xray, `[{"protocol":"trojan","settings":{"servers":[{"address":"192.0.2.1","port":443,"password":"pw"}]},"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"downloadSettings":{"address":"192.0.2.3","port":443,"network":"xhttp"}}}}]`), true},
		"mihomo document, clear download":   {document(documentlink.Mihomo, `[{"type":"vless","server":"192.0.2.1","port":443,"uuid":"`+id+`","tls":true,"network":"xhttp","xhttp-opts":{"download-settings":{"server":"192.0.2.3","tls":false}}}]`), true},
		"mihomo document, download as main": {document(documentlink.Mihomo, `[{"type":"vless","server":"192.0.2.1","port":443,"uuid":"`+id+`","tls":true,"network":"xhttp","xhttp-opts":{"download-settings":{"server":"192.0.2.3"}}}]`), false},
		"nothing an engine reads":           {"nonsense://192.0.2.1", false},
	} {
		if got := SendsInTheClear(c.link); got != c.clear {
			t.Errorf("%s: in the clear %v", name, got)
		}
	}
}

// Xray opens a VLESS download in the clear at a private address only, mihomo at any.
func TestAClearDownloadIsKnownToBothEngines(t *testing.T) {
	link := "vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?type=xhttp&mode=packet-up&security=tls&sni=a.test&extra=" +
		url.QueryEscape(`{"downloadSettings":{"address":"192.168.1.9","port":443,"network":"xhttp","security":"none"}}`)
	for _, engine := range []string{"xray", "mihomo"} {
		if carrier := lookupOn(engine, link); carrier == nil || !carrier.inTheClear(link) {
			t.Errorf("%s does not say so", engine)
		}
	}
}

func TestALinkThatPanicsAnEngineIsNotTakenForAHiddenOne(t *testing.T) {
	previous := linkEngines
	t.Cleanup(func() { linkEngines = previous })
	linkEngines = []linkEngine{{
		engine:     "test",
		match:      func(string, string) bool { return true },
		inTheClear: func(string) bool { panic("made up") },
	}}
	if !SendsInTheClear("any") {
		t.Error("said to hide its target")
	}
}
