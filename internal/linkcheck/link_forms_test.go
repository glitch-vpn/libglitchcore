//go:build !no_xray && !no_mihomo

package linkcheck

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

func TestBothBalancersKeepHysteria2(t *testing.T) {
	links := []string{"trojan://pw@127.0.0.1:443#one", "hysteria2://pw@127.0.0.1:8443#two"}
	for _, r := range Check(Request{Links: links}).Results {
		if !r.Xray.Carried || !r.Mihomo.Carried {
			t.Fatal("no common engine for the pool")
		}
	}
	x, err := xrayconfig.BuildConfigPreResolvedBy(links, xrayconfig.BalancerOptions{}, routing.Profile{}, "none", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(x.PoolLinks, links) || len(x.Config.RouterConfig.Balancers) != 1 ||
		len(x.OutboundTags) != 2 || x.Config.OutboundConfigs[1].Protocol != "hysteria" {
		t.Error("incomplete xray pool")
	}
	m, err := mihomoconfig.BuildRawConfig(links, mihomoconfig.Inbound{MixedPort: 1080}, mihomoconfig.Options{}, routing.Profile{})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Proxy) != 2 || m.Proxy[1]["type"] != "hysteria2" || len(m.ProxyGroup) != 1 ||
		!slices.Equal(m.ProxyGroup[0]["proxies"].([]string), mihomoconfig.ProxyNames(links)) {
		t.Error("incomplete mihomo group")
	}
}

func TestStoredDocumentsUnsupported(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`[{"server":"127.0.0.1","port":443,"password":"secret"}]`))
	links := []string{"xray://" + payload, "MiHoMo://" + payload, "xray://not-valid!#secret"}
	for _, result := range Check(Request{Links: links}).Results {
		for _, got := range []linkverdict.Verdict{result.Xray, result.Mihomo} {
			want := linkverdict.Verdict{Code: linkverdict.Unsupported, Detail: "outbound document is not supported"}
			if got != want {
				t.Errorf("verdict = %+v, want %+v", got, want)
			}
		}
	}
}

// The forms a share link's own format allows, read alike by both engines. An
// empty code is a carried link.
func TestLinkFormsReadAlikeByBothEngines(t *testing.T) {
	userInfo := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:hunter2"))
	padded := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:hunter2x"))
	legacy := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:hunter2@192.0.2.1:8388"))
	key := "YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D"

	// "aes-256-gcm:aa?x" is YWVzLTI1Ni1nY206YWE/eA== in the standard alphabet.
	slashed := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:aa?x"))
	urlSafe := base64.URLEncoding.EncodeToString([]byte("aes-256-gcm:aa?x"))
	slashKey := "tx/tRizJN9K8y+uKlW2qjlIYctPZ6U7xPPcUgp3u0AA="

	type form struct{ name, link, code string }
	shadowsocks := []form{
		{"plain", "ss://aes-256-gcm:hunter2@192.0.2.1:8388", ""},
		{"base64 user info", "ss://" + userInfo + "@192.0.2.1:8388#n", ""},
		{"percent-encoded padding", "ss://" + padded[:len(padded)-1] + "%3D@192.0.2.1:8388", ""},
		{"trailing slash", "ss://" + userInfo + "@192.0.2.1:8388/", ""},
		{"slash and name", "ss://" + userInfo + "@192.0.2.1:8388/#name", ""},
		{"outline", "ss://" + userInfo + "@192.0.2.1:8388/?outline=1", ""},
		{"empty plugin", "ss://" + userInfo + "@192.0.2.1:8388/?plugin=", ""},
		{"empty separate plugins", "ss://" + userInfo + "@192.0.2.1:8388/?v2ray-plugin=&gost=&shadow-tls=", ""},
		{"legacy", "ss://" + legacy + "#n", ""},
		{"2022 percent-encoded", "ss://2022-blake3-aes-256-gcm:" + key + "@192.0.2.1:8888#Example3", ""},
		{"IPv6", "ss://" + userInfo + "@[2001:db8::1]:8388/", ""},
		{"unbracketed IPv6", "ss://" + userInfo + "@2001:db8::1:8388/?outline=1", ""},
		{"lone percent in the name", "ss://" + userInfo + "@192.0.2.1:8388#50%", ""},
		{"base64 with a slash", "ss://" + slashed + "@192.0.2.1:8388", ""},
		{"base64 with a slash, unpadded", "ss://" + strings.TrimRight(slashed, "=") + "@192.0.2.1:8388/?outline=1", ""},
		{"URL-safe base64", "ss://" + urlSafe + "@192.0.2.1:8388", ""},
		{"URL-safe base64, unpadded", "ss://" + strings.TrimRight(urlSafe, "=") + "@192.0.2.1:8388", ""},
		{"2022 key with a slash as written", "ss://2022-blake3-aes-256-gcm:" + slashKey + "@192.0.2.1:8888", ""},
		{"2022 keys with slashes as written", "ss://2022-blake3-aes-256-gcm:/wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:" + slashKey + "@[2001:db8::1]:8888/#n", ""},
		{"slash in the password", "ss://aes-256-gcm:a/b@192.0.2.1:8388", ""},
		{"slash, then at sign in the password", "ss://aes-256-gcm:a/b@c@192.0.2.1:8388", ""},
		{"at sign, then slash in the password", "ss://aes-256-gcm:a@b/c@192.0.2.1:8388", linkverdict.Malformed},
		{"host in the password", "ss://aes-256-gcm:a@192.0.2.9:81/b@192.0.2.1:80", linkverdict.Malformed},
		{"host with no port in the password", "ss://aes-256-gcm:pw@good.example.com/@192.0.2.9:81", linkverdict.Malformed},
		{"host after base64 user info", "ss://" + userInfo + "@good.example.com/@192.0.2.9:81", linkverdict.Malformed},
		{"host after base64 with a slash", "ss://" + slashed + "@192.0.2.1:80/@192.0.2.9:81", linkverdict.Malformed},
		{"host with no port before an at sign", "ss://good.example.com/@192.0.2.9:80", linkverdict.Malformed},
		{"two plugin parameters", "ss://" + userInfo + "@192.0.2.1:8388?plugin=&plugin=obfs-local", linkverdict.Unsupported},
		{"legacy with escaped padding", "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pw@192.0.2.1:8388x"))[:39] + "%3D", linkverdict.Malformed},
		{"unknown plugin", "ss://" + userInfo + "@192.0.2.1:8388/?plugin=unknown-plugin", linkverdict.Unsupported},
		{"at sign after the path", "ss://aes-256-gcm:pw@192.0.2.1:80/@192.0.2.9:80", linkverdict.Malformed},
		{"no password", "ss://aes-256-gcm:@192.0.2.1:8388", linkverdict.Malformed},
		{"no method", "ss://:pw@192.0.2.1:8388", linkverdict.Malformed},
		{"user info not base64", "ss://nocolon@192.0.2.1:8388", linkverdict.Malformed},
		{"space in user info", "ss://aes-256-gcm:a b@192.0.2.1:8388", linkverdict.Malformed},
		{"bad escape", "ss://aes-256-gcm:a%zz@192.0.2.1:8388", linkverdict.Malformed},
		{"no port", "ss://" + userInfo + "@192.0.2.1/", linkverdict.Malformed},
		{"unbracketed address that is none", "ss://" + userInfo + "@2001:db8:1:8388", linkverdict.Malformed},
	}
	for _, f := range shadowsocks {
		t.Run("ss/"+f.name, func(t *testing.T) {
			got := Check(Request{Links: []string{f.link}}).Results[0]
			if got.Xray.Code != f.code || got.Mihomo.Code != f.code {
				t.Errorf("xray %q (%s), mihomo %q (%s), want %q", got.Xray.Code, got.Xray.Detail, got.Mihomo.Code, got.Mihomo.Detail, f.code)
			}
		})
	}

	for _, link := range []string{"trojan://192.0.2.1", "trojan://:pw@192.0.2.1:443", "vless://@192.0.2.1:443?security=tls"} {
		if got := Check(Request{Links: []string{link}}).Results[0]; got.Xray.Carried || got.Mihomo.Carried {
			t.Errorf("%s: xray %+v, mihomo %+v, want both refused", link, got.Xray, got.Mihomo)
		}
	}
	for _, link := range []string{
		"trojan://pw@192.0.2.1?sni=example.com",
		"trojan://pw@[2001:db8::1]/#n",
	} {
		got := Check(Request{Links: []string{link}}).Results[0]
		if !got.Xray.Carried || !got.Mihomo.Carried {
			t.Errorf("%s: xray %+v, mihomo %+v", link, got.Xray, got.Mihomo)
		}
	}
	for _, link := range []string{"hysteria2://pw@192.0.2.1?sni=example.com", "hy2://pw@192.0.2.1/", "anytls://pw@192.0.2.1"} {
		if got := Check(Request{Links: []string{link}}).Results[0]; !got.Mihomo.Carried {
			t.Errorf("%s: mihomo %+v", link, got.Mihomo)
		}
	}
	for _, link := range []string{
		"trojan://pw@192.0.2.1:0?sni=example.com",
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1?security=tls",
	} {
		got := Check(Request{Links: []string{link}}).Results[0]
		if got.Xray.Carried || got.Mihomo.Carried {
			t.Errorf("%s: xray %+v, mihomo %+v, want both refused", link, got.Xray, got.Mihomo)
		}
	}
}

func TestSSSeparatePlugins(t *testing.T) {
	const base = "ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:8388/?"
	for _, tc := range []struct {
		key, data string
		carry     bool
	}{
		{"v2ray-plugin", `{"mode":"websocket","path":"/ws","tls":true}`, true},
		{"gost", `{"route":"ws","host":"h.test"}`, true},
		{"shadow-tls", `{"address":"192.0.2.1","port":8388,"version":"3","password":"SECRET","host":"h.test"}`, true},
		{"shadow-tls", `{"address":"192.0.2.2","version":3,"password":"SECRET","host":"h.test"}`, false},
		{"gost", `{"route":"wss","port":"123"}`, false},
		{"gost", `{"route":"SECRET"}`, false},
		{"v2ray-plugin", "SECRET", false},
		{"gost", "SECRET", false},
	} {
		link := base + tc.key + "=" + base64.StdEncoding.EncodeToString([]byte(tc.data))
		got := Check(Request{Links: []string{link}}).Results[0]
		if got.Xray.Code != linkverdict.Unsupported || !strings.Contains(got.Xray.Detail, tc.key) || got.Mihomo.Carried != tc.carry || strings.Contains(got.Mihomo.Detail+got.Xray.Detail, "SECRET") {
			t.Errorf("%s: expected named Xray refusal and mihomo carried=%t", tc.key, tc.carry)
		}
	}
}

func TestSSPluginVerdicts(t *testing.T) {
	const user = "ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:8388/?"
	legacy := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pw@192.0.2.1:8388")) + "?"
	shadow := base64.StdEncoding.EncodeToString([]byte(`{"version":"3","host":"edge.test","password":"SECRET;="}`))
	for _, tc := range []struct {
		link    string
		carried bool
	}{
		{user + "plugin=obfs-local%3Bobfs%3Dhttp#name", true},
		{user + "plugin=v2ray-plugin;tls", true},
		{legacy + "shadow-tls=" + shadow, true},
		{user + "shadow-tls=SECRET", false},
		{user + "shadow-tls=" + shadow + "&plugin=v2ray-plugin", false},
		{user + "gost=" + shadow + "&plugin=v2ray-plugin", false},
		{user + "v2ray-plugin=" + shadow + "&shadow-tls=" + shadow, false},
	} {
		got := Check(Request{Links: []string{tc.link}}).Results[0]
		if got.Xray.Code != linkverdict.Unsupported || got.Mihomo.Carried != tc.carried || strings.Contains(got.Mihomo.Detail+got.Xray.Detail, "SECRET") {
			t.Errorf("unexpected verdicts xray=%s mihomo=%s", got.Xray.Code, got.Mihomo.Code)
		}
	}
}

// A bad escape in a name costs no server, whatever the protocol.
func TestALonePercentInANameCostsNoServer(t *testing.T) {
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, f := range []struct {
		link         string
		xray, mihomo bool
	}{
		{"vless://" + uuid + "@192.0.2.1:443?security=tls&sni=example.com", true, true},
		{"trojan://pw@192.0.2.1", true, true},
		{"vmess://" + uuid + "@192.0.2.1:443", true, true},
		{"ss://aes-256-gcm:pw@192.0.2.1:8388", true, true},
		{"socks5://alice:pw@192.0.2.1:1080", true, true},
		{"http://alice:pw@192.0.2.1:8080", true, false},
		{"hysteria2://pw@192.0.2.1", true, true},
		{"tuic://" + uuid + ":pw@192.0.2.1", false, true},
		{"anytls://pw@192.0.2.1", false, true},
		{"wireguard://" + strings.ReplaceAll(key, "/", "%2F") + "@192.0.2.1:51820?address=10.0.0.2&publickey=" + strings.ReplaceAll(key, "/", "%2F"), false, true},
	} {
		link := f.link + "#50%"
		got := Check(Request{Links: []string{link}}).Results[0]
		if got.Xray.Carried != f.xray || got.Mihomo.Carried != f.mihomo {
			t.Errorf("%s: xray %+v, mihomo %+v", link, got.Xray, got.Mihomo)
		}
		if name := serverinfo.FromLink(link, 0).Name; name != "50%" {
			t.Errorf("%s: name %q", link, name)
		}
	}
}
