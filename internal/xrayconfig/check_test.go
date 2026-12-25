//go:build !no_xray

package xrayconfig

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	xrayLog "github.com/xtls/xray-core/common/log"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
)

func TestCheckLink(t *testing.T) {
	const secret = "never-echo-this-check-input"
	const badSSKey = "ss://2022-blake3-aes-128-gcm:AAAA@127.0.0.1:1"
	reality := testVLESSLink + "security=reality&pbk=" + strings.Repeat("A", 43)
	vmess := "vmess://" + testVMessUUID + "@127.0.0.1:1?"

	for _, tt := range []struct {
		name        string
		link        string
		fingerprint string
		code        string
		laterHop    bool
	}{
		{name: "VLESS", link: "vless://" + testVMessUUID + "@no-lookup.invalid:1?security=tls", laterHop: true},
		{name: "VMess", link: vmess, laterHop: true},
		{name: "Trojan", link: testTrojanLink, laterHop: true},
		{name: "Shadowsocks", link: "ss://aes-128-gcm:example@127.0.0.1:1", laterHop: true},
		{name: "SOCKS", link: "socks5://127.0.0.1:1"},
		{name: "HTTP", link: "http://127.0.0.1:1"},
		{name: "HTTPS", link: "https://127.0.0.1:1"},
		{name: "ECH uses own DNS", link: vmess + "security=tls&sni=name.test&ech=https://unreachable.invalid/dns-query"},
		{name: "inline ECH", link: testVLESSLink + "security=tls&ech=" + url.QueryEscape(testECHList), laterHop: true},
		{name: "VLESS ECH lookup", link: testVLESSLink + "security=tls&sni=name.test&ech=https://" + secret},
		{name: "Trojan ECH lookup", link: testTrojanLink + "ech=front.test%2Budp://" + secret},
		{name: "ECH lookup of an address", link: testLocalVLESS + "security=tls&ech=https://" + secret, code: linkverdict.Invalid},
		{name: "ECH lookup of no name", link: testTrojanLink + "sni=name.test&ech=%2Bhttps://" + secret, code: linkverdict.Invalid},
		{name: "ECH lookup by another scheme", link: testTrojanLink + "ech=front.test%2Bsdns://" + secret, code: linkverdict.Unsupported},
		{name: "Hysteria2", link: testHysteria2 + "ech=" + url.QueryEscape(testECHList), laterHop: true},
		{name: "Hysteria2 ECH lookup", link: testHysteria2 + "ech=front.test%2Budp://" + secret},
		{name: "ECH switch", link: testTrojanLink + "ech=true", code: linkverdict.Unsupported},
		{name: "ECH switched off", link: testTrojanLink + "ech=0", laterHop: true},
		{name: "ECH of none", link: testTrojanLink + "ech=none", laterHop: true},
		{name: "ECH list cut short", link: testTrojanLink + "ech=AEX%2BDQBBAAAgACA%3D", code: linkverdict.Invalid},
		{name: "ECH with a bare plus", link: testVLESSLink + "security=tls&ech=" + testECHList, laterHop: true},
		{name: "malformed inline ECH", link: testVLESSLink + "security=tls&ech=" + secret, code: linkverdict.Invalid},
		{name: "REALITY verification key", link: reality + "&pqv=" + secret, code: linkverdict.Invalid},
		{name: "raw HTTP", link: testLocalVLESS + "headerType=http", laterHop: true},
		{name: "invalid HTTP header", link: testLocalVLESS + "headerType=http&host=edge.test%0d%0a" + secret, code: linkverdict.Invalid},
		{name: "oversized HTTP request", link: testLocalVLESS + "headerType=http&path=/" + strings.Repeat("x", 8192), code: linkverdict.Invalid},
		{name: "invalid heartbeat", link: testLocalVLESS + "type=ws&heartbeatPeriod=" + secret, code: linkverdict.Invalid},
		{name: "blank", link: " \t", code: linkverdict.Malformed},
		{name: "protocol", link: "tuic://example@127.0.0.1:1", code: linkverdict.Protocol},
		{name: "malformed proxy", link: "https://example@127.0.0.1:1", code: linkverdict.Malformed},
		{name: "malformed VMess", link: "vmess://" + secret, code: linkverdict.Malformed},
		{name: "malformed SS", link: "ss://not-an-ss-payload", code: linkverdict.Malformed},
		{name: "unsafe VLESS", link: testVLESSLink + "security=none", code: linkverdict.Unsafe},
		{name: "unsafe HTTPS", link: "https://127.0.0.1:1?insecure=1", code: linkverdict.Unsafe},
		{name: "unsafe before fallback", link: testVLESSLink + "security=tls&allowInsecure=1&type=h2", code: linkverdict.Unsafe},
		{name: "unsupported header", link: testLocalVLESS + "headerType=" + secret, code: linkverdict.Unsupported},
		{name: "unsupported transport", link: testLocalVLESS + "type=" + secret, code: linkverdict.Unsupported},
		{name: "unsupported security", link: testLocalVLESS + "security=" + secret, code: linkverdict.Unsupported},
		{name: "unsupported cipher", link: "ss://" + secret + ":example@127.0.0.1:1", code: linkverdict.Unsupported},
		{name: "SOCKS credential length", link: "socks5://" + strings.Repeat("a", 256) + ":pass@127.0.0.1:1", code: linkverdict.Invalid},
		{name: "unknown fingerprint", link: testVLESSLink + "security=tls&fp=" + secret, code: linkverdict.Invalid},
		{name: "fingerprint override in pool only", link: testVLESSLink + "security=tls&fp=" + secret, fingerprint: " chrome "},
		{name: "unknown override ignored", link: testVLESSLink + "security=tls&fp=firefox", fingerprint: secret, laterHop: true},
		{name: "plain TLS intentional", link: testVLESSLink + "security=tls&fp=unsafe", laterHop: true},
		{name: "plain TLS override on REALITY", link: reality + "&fp=chrome", fingerprint: "unsafe", code: linkverdict.Invalid, laterHop: true},
		{name: "missing REALITY key", link: testVLESSLink + "security=reality", code: linkverdict.Invalid},
		{name: "invalid REALITY key", link: testVLESSLink + "security=reality&pbk=" + secret, code: linkverdict.Invalid},
		{name: "invalid REALITY short ID", link: reality + "&sid=" + secret, code: linkverdict.Invalid},
		{name: "invalid REALITY spider path", link: reality + "&spx=/%ZZ", code: linkverdict.Invalid},
		{name: "invalid vision transport", link: testVLESSLink + "security=tls&type=ws&flow=xtls-rprx-vision", code: linkverdict.Unsupported},
		{name: "vision under an HTTP header", link: testVLESSLink + "security=tls&headerType=http&flow=xtls-rprx-vision", code: linkverdict.Unsupported},
		{name: "vision under an HTTP header with REALITY", link: reality + "&headerType=http&flow=xtls-rprx-vision-udp443", code: linkverdict.Unsupported},
		{name: "HTTP path with a space", link: testLocalVLESS + "headerType=http&path=/a%20HTTP/1.1", code: linkverdict.Invalid},
		{name: "HTTP path with a control character", link: testLocalVLESS + "headerType=http&path=/a,/b%00c", code: linkverdict.Invalid},
		{name: "HTTP host with a space", link: testLocalVLESS + "headerType=http&host=a.test,b%20.test", code: linkverdict.Invalid},
		{name: "vision TCP", link: testVLESSLink + "security=tls&flow=xtls-rprx-vision", laterHop: true},
		{name: "flow refused by conf Build", link: testVLESSLink + "security=tls&flow=" + secret, code: linkverdict.Engine},
		{name: "SS 2022 key refused by core New", link: badSSKey, code: linkverdict.Engine},
	} {
		t.Run(tt.name, func(t *testing.T) {
			laterHop, err := CheckLink(tt.link, tt.fingerprint)
			got := linkverdict.From(laterHop, err)
			if got.Carried != (tt.code == "") || got.LaterHop != tt.laterHop || got.Code != tt.code {
				t.Fatalf("CheckLink verdict = %+v, want laterHop %t and code %q", got, tt.laterHop, tt.code)
			}
			if strings.Contains(got.Detail, secret) {
				t.Errorf("verdict detail carries raw link input: %q", got.Detail)
			}
		})
	}
}

func TestVMessRealityErrorsOmitKeys(t *testing.T) {
	const link = "vmess://" + testVMessUUID + "@127.0.0.1:443?security=reality&pbk="
	const secret = "fixture-secret"
	for _, suffix := range []string{"", strings.Repeat("A", 43) + "&pqv=", strings.Repeat("A", 43) + "&sid="} {
		if _, err := CheckLink(link+suffix+secret, ""); err == nil || strings.Contains(err.Error(), secret) {
			t.Error("expected a refusal without the input value")
		}
	}
}

func TestCheckLinkLaterHopMatchesChainBuild(t *testing.T) {
	const realityKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
	const download = `{"downloadSettings":{"address":"down.example","port":443,"method":"splithttp","security":"tls"}}`
	for _, tt := range []struct {
		name, link string
		browser    bool
		later      bool
	}{
		{"VLESS", testVLESSLink + "security=tls", false, true},
		{"SOCKS", "socks5://192.0.2.13:1080", false, false},
		{"fingerprint override", testVLESSLink + "security=tls&fp=unknown", false, false},
		{"ECH lookup", "vmess://" + testVMessUUID + "@192.0.2.13:443?security=tls&sni=name.test&ech=https://unreachable.invalid/dns-query", false, false},
		{"split XHTTP", xhttpLink(download), false, true},
		{"browser WebSocket", testVLESSLink + "security=tls&type=ws", true, false},
		{"browser XHTTP", xhttpLink(download), true, false},
		{"browser XHTTP with REALITY", testVLESSLink + "security=reality&type=xhttp&fp=chrome&pbk=" + realityKey, true, true},
		{"browser XHTTP download only", testVLESSLink + "security=reality&type=xhttp&fp=chrome&pbk=" + realityKey +
			"&extra=" + url.QueryEscape(download), true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("XRAY_BROWSER_DIALER", "")
			t.Setenv("xray.browser.dialer", "")
			if tt.browser {
				t.Setenv("XRAY_BROWSER_DIALER", "127.0.0.1:1")
			}
			resolveAs(t, map[string]string{"one.example": "192.0.2.11"})
			const fingerprint = "chrome"
			laterHop, err := CheckLink(tt.link, fingerprint)
			if err != nil || laterHop != tt.later {
				t.Fatalf("check = %t, %v; want laterHop=%t", laterHop, err, tt.later)
			}
			prof := namedProfile(routing.Route{To: "c1", Match: []string{"full:chain.example"}})
			prof.Targets.Chains[0].Hops = []string{"s1", "s2"}
			prof.Targets.Servers[1].Link = tt.link
			res, err := BuildConfig([]string{poolLink}, BalancerOptions{}, prof, "none")
			if err == nil {
				_, err = BuildCoreConfig(res.Config, res.OutboundTags, fingerprint)
			}
			if (err == nil) != laterHop {
				t.Fatalf("chain build error = %v; check laterHop=%t", err, laterHop)
			}
		})
	}
}

func TestCheckLinkValidatesCertificatePins(t *testing.T) {
	colonPin := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	for _, base := range []string{
		testVLESSLink + "security=tls&",
		testTrojanLink,
		"vmess://" + testVMessUUID + "@127.0.0.1:1?security=tls&",
		"https://127.0.0.1:1?",
	} {
		for _, raw := range []string{testPin, colonPin, " ," + testPin + ", " + colonPin + ","} {
			if _, err := CheckLink(base+"pcs="+url.QueryEscape(raw), ""); err != nil {
				t.Errorf("valid pin refused: %v", err)
			}
		}
		for _, raw := range []string{", ,", "abc", strings.Repeat("Z", 64), testPin + ",abc"} {
			link := base + "pcs=" + url.QueryEscape(raw)
			if _, err := BuildConfigResolvingAtDial(link); linkverdict.From(false, err).Code != linkverdict.Invalid {
				t.Errorf("invalid pin reached the engine builder: %v", err)
			}
			if _, err := CheckLink(link, ""); linkverdict.From(false, err).Code != linkverdict.Invalid {
				t.Errorf("invalid pin passed link checking: %v", err)
			}
		}
	}
}

func TestCheckLinkValidatesXHTTPDownloadTLS(t *testing.T) {
	const download = `{"address":"download.invalid","port":443,"network":"xhttp","security":"tls",`
	for _, tt := range []struct {
		tls  string
		code string
	}{
		{`{"pinnedPeerCertSha256":"` + testPin + `"}`, ""},
		{`{"pinnedPeerCertSha256":", ,"}`, linkverdict.Invalid},
		{`{"allowInsecure":true}`, linkverdict.Unsafe},
		{`{"echConfigList":"a.test+https://1.1.1.1/dns-query"}`, ""},
		{`{"echConfigList":"false"}`, ""},
		{`{"echConfigList":"true"}`, linkverdict.Unsupported},
		{`{"echConfigList":"a.test+tls://1.1.1.1"}`, linkverdict.Unsupported},
		{`{"echConfigList":"a.test+udp://"}`, linkverdict.Unsupported},
		{`{"echConfigList":"+https://1.1.1.1/"}`, linkverdict.Invalid},
		{`{"echConfigList":"no list"}`, linkverdict.Invalid},
	} {
		extra := `{"downloadSettings":` + download + `"tlsSettings":` + tt.tls + `}}`
		_, err := CheckLink(testVLESSLink+"security=tls&type=xhttp&extra="+url.QueryEscape(extra), "")
		if got := linkverdict.From(false, err); got.Code != tt.code {
			t.Errorf("xhttp download TLS settings = %s: code = %q, want %q", tt.tls, got.Code, tt.code)
		}
	}
}

func TestCheckLinkDoesNotUseTheStartupResolver(t *testing.T) {
	old := lookupIPv4
	lookupIPv4 = func(context.Context, string) ([]net.IP, error) {
		t.Error("check performed a DNS lookup")
		return nil, errors.New("unexpected DNS lookup")
	}
	t.Cleanup(func() { lookupIPv4 = old })
	if _, err := CheckLink("vless://"+testVMessUUID+"@no-lookup.invalid:1?security=tls", ""); err != nil {
		t.Fatal(err)
	}
}

func TestVMessSharedJSONXHTTPErrorKeepsValuesOut(t *testing.T) {
	for _, tt := range []struct{ extra, secret string }{
		{`{"sessionIDPlacement":"private-option-value"}`, "private-option-value"},
		{`{"serverMaxHeaderBytes":9876543210123}`, "9876543210123"},
	} {
		_, err := CheckLink(vmessShared(t, map[string]any{"net": "xhttp", "extra": tt.extra}), "")
		if err == nil || strings.Contains(err.Error(), tt.secret) {
			t.Fatalf("expected a safe XHTTP build error, got %v", err)
		}
	}
}

func TestBuildErrorBesideXHTTPNamesItsCause(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", t.TempDir())
	ob, _, err := outboundFromLink(testVLESSLink+"security=tls&type=xhttp&path=/x", OutboundTag, keepHost)
	if err != nil {
		t.Fatal(err)
	}
	var cfg xrayConf.Config
	if err := json.Unmarshal([]byte(`{"routing":{"rules":[{"domain":["geosite:none"],"outboundTag":"direct"}]}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.OutboundConfigs = []xrayConf.OutboundDetourConfig{*ob}
	if _, err := BuildCoreConfig(&cfg, []string{OutboundTag}, ""); err == nil || !strings.Contains(err.Error(), "geosite") {
		t.Fatalf("err = %v, want one naming the missing geosite file", err)
	}
}

func TestXHTTPBuildRefusesEnvironmentDependentSettings(t *testing.T) {
	const download = `{"downloadSettings":{"address":"down.example","port":443,"network":"xhttp","security":"tls",`
	for _, tt := range []struct {
		name, extra, code string
	}{
		{"certificate file", download + `"tlsSettings":{"certificates":[{"certificateFile":"fixture.pem"}]}}}`, linkverdict.Unsafe},
		{"session length", `{"sessionIDTable":"abcdef","sessionIDLength":"1-1025"}`, linkverdict.Invalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			link := xhttpLink(tt.extra)
			if _, err := CheckLink(link, ""); linkverdict.From(false, err).Code != tt.code {
				t.Errorf("check refusal = %v, want %s", err, tt.code)
			}
			if _, err := BuildConfigResolvingAtDial(link); linkverdict.From(false, err).Code != tt.code {
				t.Errorf("start build refusal = %v, want %s", err, tt.code)
			}
		})
	}
}

func TestCheckLinkKeepsTheSessionDNSAndLogHandler(t *testing.T) {
	res, err := BuildConfigResolvingAtDial(testLocalVLESS)
	if err != nil {
		t.Fatal(err)
	}
	const host = "session-host.test"
	const ip = "192.0.2.1"
	ApplyDNS(res.Config, dnsconfig.Config{
		Mode:    dnsconfig.ModeFakeIP,
		Servers: []string{"127.0.0.1:1"},
		Hosts:   map[string][]string{host: {ip}},
	}, RoutingProfile{})
	built, err := BuildCoreConfig(res.Config, res.OutboundTags, "")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := instance.NewSession(context.Background(), built)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		instance.EndSession(inst)
		_ = inst.Close()
		instance.ForgetGeoLists()
	})
	handler := &checkLogHandler{marker: &xrayLog.GeneralMessage{Content: "current session log handler"}}
	xrayLog.RegisterHandler(handler)

	checked := make(chan struct{})
	go func() {
		defer close(checked)
		for range 100 {
			_, _ = CheckLink(testLocalVLESS, "")
			_, _ = CheckLink("ss://2022-blake3-aes-128-gcm:AAAA@127.0.0.1:1", "")
		}
	}()
	defer func() { <-checked }()
	for range 100 {
		ips, err := internet.LookupForIP(host, internet.DomainStrategy_USE_IP4, nil)
		if err != nil || len(ips) != 1 || ips[0].String() != ip {
			t.Fatalf("lookup during check = %v, %v; want the session's static host", ips, err)
		}
		handler.seen.Store(false)
		xrayLog.Record(handler.marker)
		if !handler.seen.Load() {
			t.Fatal("check replaced the active session's log handler")
		}
	}
}

type checkLogHandler struct {
	marker xrayLog.Message
	seen   atomic.Bool
}

func (h *checkLogHandler) Handle(m xrayLog.Message) {
	if m == h.marker {
		h.seen.Store(true)
	}
}
func (*checkLogHandler) Severity() xrayLog.Severity { return xrayLog.Severity_Unknown }

func TestBuildCoreConfig_RealityFingerprint(t *testing.T) {
	const (
		reality  = testVLESSLink + "security=reality&pbk=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA&fp="
		download = `{"downloadSettings":{"address":"dl.example.com","port":443,"network":"xhttp","security":"reality",
			"realitySettings":{"publicKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","fingerprint":"iOS"}}}`
	)
	build := func(link, fingerprint string) *xrayConf.Config {
		t.Helper()
		res, err := BuildConfig([]string{link}, BalancerOptions{}, chainProfile(linkOne, reality+"qq"), "none")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := BuildCoreConfig(res.Config, res.OutboundTags, fingerprint); err != nil {
			t.Fatal(err)
		}
		return res.Config
	}
	for _, tt := range []struct{ name, link, session, want string }{
		{"modern", reality + "firefox", "", "firefox"},
		{"random", reality + "random", "", "random"},
		{"old in the link", reality + "ios", "", "chrome"},
		{"old in the session", reality + "firefox", "edge", "chrome"},
		{"randomized", reality + "randomized", "", "chrome"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := build(tt.link, tt.session)
			if got := outboundByTag(t, cfg, OutboundTag).StreamSetting.REALITYSettings.Fingerprint; got != tt.want {
				t.Errorf("server fingerprint = %q, want %q", got, tt.want)
			}
			if got := outboundByTag(t, cfg, "rc-c1-1").StreamSetting.REALITYSettings.Fingerprint; got != "chrome" {
				t.Errorf("chain hop fingerprint = %q, want chrome", got)
			}
		})
	}
	t.Run("XHTTP download", func(t *testing.T) {
		cfg := build(reality+"chrome&type=xhttp&extra="+url.QueryEscape(download), "")
		stream := outboundByTag(t, cfg, OutboundTag).StreamSetting.XHTTPSettings.DownloadSettings
		if got := stream.REALITYSettings.Fingerprint; got != "chrome" {
			t.Errorf("download fingerprint = %q, want chrome", got)
		}
	})
	t.Run("plain TLS", func(t *testing.T) {
		cfg := build(testVLESSLink+"security=tls&fp=chrome", "ios")
		if got := outboundByTag(t, cfg, OutboundTag).StreamSetting.TLSSettings.Fingerprint; got != "ios" {
			t.Errorf("fingerprint = %q, want ios", got)
		}
	})
}

func TestRealitySpiderKeepsItsPathAlone(t *testing.T) {
	const spider = "/a?p=1-9223372036854775807&c=1000000"
	key := strings.Repeat("A", 43)
	for leg, link := range map[string]string{
		"root": testVLESSLink + "type=tcp&security=reality&sni=a.example&fp=chrome&pbk=" + key + "&spx=" + url.QueryEscape(spider),
		"download": xhttpLink(`{"downloadSettings":{"address":"down.example","port":443,"network":"xhttp","security":"reality",` +
			`"realitySettings":{"serverName":"a.example","fingerprint":"chrome","publicKey":"` + key + `","spiderX":"` + spider + `"}}}`),
	} {
		if got := dialled(t, link).REALITYSettings.SpiderX; got != "/a" {
			t.Errorf("%s: spider = %q", leg, got)
		}
	}
}
