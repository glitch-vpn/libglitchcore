//go:build !no_mihomo

package mihomoconfig

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestCheckLinkFingerprint(t *testing.T) {
	const reality = testVLESSLink + "security=reality&pbk=" + trojanRealityPublicKey
	for _, tt := range []struct {
		name, link, override string
		carried, laterHop    bool
	}{
		{"unknown effective fingerprint", testVLESSLink + "security=tls&fp=unknown", "", false, false},
		{"valid override wins in the pool", testVLESSLink + "security=tls&fp=unknown", " chrome ", true, false},
		{"unrecognized override leaves the link setting", testVLESSLink + "security=tls&fp=chrome", "unsafe", true, true},
		{"unrecognized override does not hide a bad link setting", testVLESSLink + "security=tls&fp=unknown", "unsafe", false, false},
		{"explicit standard TLS", testVLESSLink + "security=tls&fp=none", "", true, true},
		{"legacy fingerprint", testVLESSLink + "security=tls&fp=chrome_pq", "", true, true},
		{"no TLS", testVLESSLink + "fp=unknown", "", true, true},
		{"HTTP/3 does not use uTLS", xhttpTestLink + "type=xhttp&security=tls&alpn=h3&fp=unknown", "", true, true},
		{"REALITY requires uTLS", reality, "", false, false},
		{"REALITY refuses standard TLS", reality + "&fp=none", "", false, false},
		{"REALITY accepts the override in the pool", reality, "firefox", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			laterHop, err := CheckLink(tt.link, tt.override)
			if got := linkverdict.From(laterHop, err); got.Carried != tt.carried || got.LaterHop != tt.laterHop ||
				!tt.carried && got.Code != linkverdict.Invalid {
				t.Fatalf("CheckLink = %+v, want carried=%v", got, tt.carried)
			}
			cfg, err := BuildConfig([]string{tt.link}, Inbound{MixedPort: 17890}, Options{Fingerprint: tt.override}, routing.Profile{})
			if (err == nil) != tt.carried {
				t.Fatalf("BuildConfig error = %v, want carried=%v", err, tt.carried)
			}
			if cfg != nil {
				_ = cfg.Proxies[Target([]string{tt.link})].Close()
			}
		})
	}
}

func TestFingerprintOverrideDoesNotMakeMihomoHopUsable(t *testing.T) {
	const link = "vless://" + testUUID + "@192.0.2.13:443?security=tls&fp=unknown"
	prof := namedProfile(routing.Route{To: "c1", Match: []string{"full:chain.example"}})
	prof.Targets.Chains[0].Hops = []string{"s1", "s2"}
	prof.Targets.Servers[1].Link = link
	const fingerprint = "chrome"
	laterHop, err := CheckLink(link, fingerprint)
	if err != nil || laterHop {
		t.Fatalf("check = %t, %v; want usable in the pool only", laterHop, err)
	}
	_, err = BuildConfig([]string{namedPoolLink}, Inbound{MixedPort: 17890}, Options{Fingerprint: fingerprint}, prof)
	if got := linkverdict.From(false, err); got.Code != linkverdict.Invalid {
		t.Fatalf("chain build = %+v, want invalid fingerprint", got)
	}
}

func TestAnyTLSCheckUsesAdapterValidation(t *testing.T) {
	pmap, err := ProxyMapFromLink("anytls://fixture-password@hop.example:443")
	if err != nil {
		t.Fatal(err)
	}
	pmap["ech-opts"] = map[string]any{"enable": true, "config": "not-base64"}
	proxy, startErr := parseProxy(pmap)
	if startErr == nil {
		_ = proxy.Close()
		t.Fatal("startup adapter accepted an invalid ECH config")
	}
	if checkErr := checkProxy(pmap); checkErr == nil || checkErr.Error() != startErr.Error() {
		t.Errorf("check error = %v, want the startup adapter error %v", checkErr, startErr)
	}
	if _, changed := pmap["disable-reuse"]; changed {
		t.Error("check changed the startup proxy map")
	}
}

func TestCheckLinkRefusals(t *testing.T) {
	const private = "private-mark"
	const wgNoAddress = "wireguard://" + wgPrivateKey + "@192.0.2.10:51820?publickey=" + wgPublicKey
	for _, tt := range []struct{ name, link, code string }{
		{"blank", " ", linkverdict.Malformed},
		{"unknown", "unknown://" + private + "@node.invalid", linkverdict.Protocol},
		{"HTTP", "https://" + private + "@node.invalid:443", linkverdict.Unsafe},
		{"malformed URL", "trojan://" + private + "@node.invalid:bad", linkverdict.Malformed},
		{"VLESS security", testVLESSLink + "security=" + private, linkverdict.Unsupported},
		{"VLESS missing REALITY key", testVLESSLink + "security=reality&fp=chrome", linkverdict.Invalid},
		{"VLESS invalid REALITY key", testVLESSLink + "security=reality&fp=chrome&pbk=" + private, linkverdict.Engine},
		{"VLESS invalid short ID", testVLESSLink + "security=reality&fp=chrome&pbk=" + trojanRealityPublicKey + "&sid=1z", linkverdict.Engine},
		{"VLESS long flow", testVLESSLink + "flow=" + strings.Repeat(private, 2), linkverdict.Engine},
		{"VLESS malformed pin", testVLESSLink + "security=tls&pcs=" + private, linkverdict.Invalid},
		{"VLESS short hex pin", testVLESSLink + "security=tls&hpkp=00", linkverdict.Invalid},
		{"VLESS accepts hex pin", testVLESSLink + "security=tls&pcs=" + testCertPin, ""},
		{"AnyTLS malformed pin", "anytls://example@node.invalid:443?pcs=" + private, linkverdict.Invalid},
		{"XHTTP malformed download pin", xhttpTestLink + "type=xhttp&security=tls&extra=" + url.QueryEscape(
			`{"downloadSettings":{`+xhttpTestDownload+`,"security":"tls","tlsSettings":{"pinnedPeerCertSha256":"`+private+`"}}}`), linkverdict.Invalid},
		{"XHTTP unsupported extra", xhttpTestLink + "type=xhttp&extra=" + url.QueryEscape(`{"`+private+`":true}`), linkverdict.Unsupported},
		{"SS cipher", "ss://" + private + ":example@node.invalid:8388", linkverdict.Engine},
		{"Hy2 obfuscation", "hy2://example@node.invalid:443?obfs=" + private + "&obfs-password=example", linkverdict.Engine},
		{"Hy2 pin", "hy2://example@node.invalid:443?pinSHA256=" + private, linkverdict.Engine},
		{"TUIC pin", "tuic://example@node.invalid:443?pcs=" + private, linkverdict.Engine},
		{"WireGuard address", wgNoAddress, linkverdict.Engine},
	} {
		t.Run(tt.name, func(t *testing.T) {
			laterHop, err := CheckLink(tt.link, "")
			got := linkverdict.From(laterHop, err)
			if got.Code != tt.code || got.Carried != (tt.code == "") || got.LaterHop != got.Carried || strings.Contains(got.Detail, private) {
				t.Fatalf("CheckLink = %+v, want code %q", got, tt.code)
			}
		})
	}
}

func TestCheckLinkLaterHopMatchesChainBuild(t *testing.T) {
	const vless = "vless://" + testUUID + "@192.0.2.13:443?security=tls"
	for _, tt := range []struct {
		name, link string
		later      bool
	}{
		{"SOCKS", "socks5://192.0.2.13:1080", true},
		{"Shadowsocks", namedPoolLink, true},
		{"VLESS", vless, true},
		{"VLESS static ECH", vless + "&ech=" + url.QueryEscape(testECHList), true},
		{"VLESS ECH lookup", vless + "&ech=true", false},
		{"VMess", "vmess://" + testUUID + "@192.0.2.13:443?type=tcp&security=tls", true},
		{"Trojan", testTrojanLink, true},
		{"Hysteria2", namedLinkTwo, true},
		{"TUIC", "tuic://example@192.0.2.13:443", true},
		{"AnyTLS", "anytls://example@192.0.2.13:443", true},
		{"AnyTLS ECH lookup", "anytls://example@192.0.2.13:443?ech=1", false},
		{"WireGuard", twoPeerINI, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			laterHop, err := CheckLink(tt.link, "")
			if err != nil || laterHop != tt.later {
				t.Fatalf("CheckLink = %v, %v; want laterHop=%v, nil", laterHop, err, tt.later)
			}
			prof := namedProfile(routing.Route{To: "c1", Match: []string{"full:chain.example"}})
			prof.Targets.Chains[0].Hops = []string{"s1", "s2"}
			prof.Targets.Servers[1].Link = tt.link
			cfg, err := BuildConfig([]string{namedPoolLink}, Inbound{MixedPort: 17890}, Options{}, prof)
			if !tt.later {
				if !errors.Is(err, ErrEchLookup) {
					t.Fatalf("chain build error = %v, want ECH refusal", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("chain build: %v", err)
			}
			for _, proxy := range cfg.Proxies {
				_ = proxy.Close()
			}
			if got := cfg.Proxies["rc-c1-1"].ProxyInfo().DialerProxy; got != "rc-c1-0" {
				t.Fatalf("later hop's dialer-proxy = %q", got)
			}
		})
	}

	// Chain startup would resolve these names through the previous hop.
	for _, link := range []string{
		"hy2://example@hop.invalid:443",
		"tuic://example@hop.invalid:443",
		xhttpTestLink + "type=xhttp&security=tls&alpn=h3",
		strings.ReplaceAll(twoPeerINI, "203.0.113.7", "hop.invalid"),
	} {
		if laterHop, err := CheckLink(link, ""); !laterHop || err != nil {
			t.Errorf("CheckLink on a UDP hop with an unresolved name = %v, %v", laterHop, err)
		}
	}
}
