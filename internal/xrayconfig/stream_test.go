package xrayconfig

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

const (
	testVMessUUID  = "6f4b7a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b"
	testVLESSLink  = "vless://" + testVMessUUID + "@203.0.113.5:443?"
	testLocalVLESS = "vless://" + testVMessUUID + "@127.0.0.1:443?"
	testTrojanLink = "trojan://made-up-password@203.0.113.5:443?"
	testPin        = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// buildLink runs the link through xray's own config builder, which checks
// what the outbound and its stream settings say.
func buildLink(t *testing.T, link string) *BuildResult {
	t.Helper()
	res, err := BuildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	if _, err := res.Config.Build(); err != nil {
		t.Fatalf("xray rejects the config: %v", err)
	}
	return res
}

func builtXHTTP(t *testing.T, cfg *xrayCore.Config, tag string) *splithttp.Config {
	t.Helper()
	for _, ob := range cfg.Outbound {
		if ob.Tag != tag {
			continue
		}
		sender, err := ob.SenderSettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		stream := sender.(interface{ GetStreamSettings() *internet.StreamConfig }).GetStreamSettings()
		for _, transport := range stream.GetTransportSettings() {
			settings, err := transport.Settings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			if xhttp, ok := settings.(*splithttp.Config); ok {
				return xhttp
			}
		}
		break
	}
	t.Fatalf("no XHTTP settings for %q", tag)
	return nil
}

func TestStream_SkipVerificationIsRefusedNamingPCS(t *testing.T) {
	for name, link := range map[string]string{
		"vless_allowInsecure":  testVLESSLink + "security=tls&allowInsecure=1",
		"vless_insecure":       testVLESSLink + "security=tls&type=ws&insecure=true",
		"vless_allow_insecure": testVLESSLink + "security=tls&allow_insecure=1",
		"trojan_allowInsecure": testTrojanLink + "security=tls&allowInsecure=true",
		"trojan_implied_tls":   testTrojanLink + "allowInsecure=1",
		"trojan_security_none": testTrojanLink + "security=none&insecure=1",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := BuildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
			if err == nil || !strings.Contains(err.Error(), "pcs") {
				t.Fatalf("BuildConfig = %v, want a refusal naming pcs", err)
			}
		})
	}
}

func TestStream_PinAnswersForASkippedVerification(t *testing.T) {
	for name, link := range map[string]string{
		"vless": testVLESSLink + "security=tls&allowInsecure=1&pcs=" + testPin,
		"vmess": vmessShared(t, map[string]any{"tls": "tls", "allowInsecure": 1, "pcs": testPin}),
	} {
		t.Run(name, func(t *testing.T) {
			tls := buildLink(t, link).Config.OutboundConfigs[0].StreamSetting.TLSSettings
			if tls.AllowInsecure || tls.PinnedPeerCertSha256 != testPin {
				t.Fatalf("tls = %+v", tls)
			}
		})
	}
}

func TestStream_SkipVerificationWithoutTLSIsHarmless(t *testing.T) {
	for name, link := range map[string]string{
		"vless": testLocalVLESS + "security=none&allowInsecure=1",
		"vmess": vmessShared(t, map[string]any{"tls": "", "insecure": "1"}),
	} {
		t.Run(name, func(t *testing.T) {
			if tls := buildLink(t, link).Config.OutboundConfigs[0].StreamSetting.TLSSettings; tls != nil {
				t.Fatalf("a link without TLS must get no TLS settings: %+v", tls)
			}
		})
	}
}

func TestStream_PinnedCertificateReachesVLESSAndTrojan(t *testing.T) {
	for name, link := range map[string]string{
		"vless":  testVLESSLink + "security=tls&sni=a.example.com&pcs=" + testPin + "&vcn=cert.example.com",
		"trojan": testTrojanLink + "sni=a.example.com&pcs=" + testPin + "&vcn=cert.example.com",
	} {
		t.Run(name, func(t *testing.T) {
			tls := buildLink(t, link).Config.OutboundConfigs[0].StreamSetting.TLSSettings
			if tls.ServerName != "a.example.com" || tls.PinnedPeerCertSha256 != testPin || tls.VerifyPeerCertByName != "cert.example.com" {
				t.Fatalf("tls = %+v", tls)
			}
		})
	}
}

func TestStream_HTTPHeader(t *testing.T) {
	for name, link := range map[string]string{
		"vless":  testLocalVLESS + "type=raw&headerType=http&path=/a,/b&host=a.test,b.test",
		"trojan": testTrojanLink + "headerType=http&path=/a,/b&host=a.test,b.test",
		"vmess":  vmessShared(t, map[string]any{"net": "tcp", "type": "http", "path": "/a,/b", "host": "a.test,b.test"}),
	} {
		t.Run(name, func(t *testing.T) {
			tcp := buildLink(t, link).Config.OutboundConfigs[0].StreamSetting.TCPSettings
			var header struct {
				Type    string
				Request struct {
					Path    []string
					Headers map[string][]string
				}
			}
			if tcp == nil || json.Unmarshal(tcp.HeaderConfig, &header) != nil || header.Type != "http" ||
				strings.Join(header.Request.Path, "|") != "/a|/b" || strings.Join(header.Request.Headers["Host"], "|") != "a.test|b.test" {
				t.Fatal("missing HTTP header paths or hosts")
			}
		})
	}
}

func TestStream_HTTPHeaderRejectsInvalidText(t *testing.T) {
	for _, link := range []string{
		testLocalVLESS + "headerType=http&path=/%ff",
		vmessShared(t, map[string]any{"add": "server.test\r\nX-Other: value", "net": "tcp", "type": "http"}),
	} {
		if _, err := BuildConfigResolvingAtDial(link); err == nil {
			t.Error("invalid HTTP header accepted")
		}
	}
}

func TestStream_GRPCAndWebSocket(t *testing.T) {
	for _, link := range []string{
		testLocalVLESS + "type=grpc&mode=multi&authority=edge.test&serviceName=svc",
		vmessShared(t, map[string]any{"net": "grpc", "type": "multi", "path": "svc", "host": "edge.test"}),
	} {
		g := buildLink(t, link).Config.OutboundConfigs[0].StreamSetting.GRPCSettings
		if !g.MultiMode || g.Authority != "edge.test" || g.ServiceName != "svc" {
			t.Error("missing gRPC options")
		}
	}
	ws := buildLink(t, testTrojanLink+"type=ws&heartbeatPeriod=30").Config.OutboundConfigs[0].StreamSetting.WSSettings
	if ws.HeartbeatPeriod != 30 {
		t.Errorf("heartbeat period = %d", ws.HeartbeatPeriod)
	}
}

func TestStream_TLSOptions(t *testing.T) {
	const suites = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	for name, link := range map[string]string{
		"vless":  testVLESSLink + "security=tls",
		"trojan": testTrojanLink + "security=tls",
		"vmess":  "vmess://" + testVMessUUID + "@127.0.0.1:443?security=tls",
	} {
		t.Run(name, func(t *testing.T) {
			for cs, want := range map[string]string{
				" " + suites + " ":                 "unsafe",
				"garbage":                          "",
				"TLS_AES_128_GCM_SHA256":           "",
				"ECDHE-RSA-AES128-GCM-SHA256":      "",
				"garbage:TLS_RSA_WITH_RC4_128_SHA": "unsafe",
			} {
				if tls := buildLink(t, link+"&cs="+url.QueryEscape(cs)).Config.OutboundConfigs[0].StreamSetting.TLSSettings; tls.Fingerprint != want {
					t.Errorf("the hello for %q is %q, want %q", cs, tls.Fingerprint, want)
				}
			}
			for fp, want := range map[string]string{"": "unsafe", "firefox": "firefox"} {
				tls := buildLink(t, link+"&ech="+url.QueryEscape(testECHList)+"&cs="+suites+"&fp="+fp).Config.OutboundConfigs[0].StreamSetting.TLSSettings
				if tls.ECHConfigList != testECHList || tls.CipherSuites != suites || tls.Fingerprint != want {
					t.Error("missing ECH, cipher suites or fingerprint")
				}
			}
			for _, query := range []string{"https://resolver.test/query", "name.test+udp://127.0.0.1"} {
				res, err := BuildConfigResolvingAtDial(link + "&sni=name.test&ech=" + url.QueryEscape(query))
				if err != nil || res.Config.OutboundConfigs[0].StreamSetting.TLSSettings.ECHConfigList != query {
					t.Errorf("lost the ECH lookup: %v", err)
				}
			}
		})
	}
}

func TestStream_RealityVerification(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 1952))
	for _, link := range []string{testVLESSLink, testTrojanLink, "vmess://" + testVMessUUID + "@127.0.0.1:443?"} {
		link += "security=reality&sni=front.test&pbk=" + strings.Repeat("A", 43) + "&pqv="
		r := buildLink(t, link+key).Config.OutboundConfigs[0].StreamSetting.REALITYSettings
		if r.Mldsa65Verify != key {
			t.Error("missing REALITY verification key")
		}
		if _, err := BuildConfigResolvingAtDial(link + "fixture-secret"); err == nil || strings.Contains(err.Error(), "fixture-secret") {
			t.Error("expected a safe refusal for an invalid verification key")
		}
	}
}

func TestStream_UnmappedTransportOrSecurityIsRefused(t *testing.T) {
	cases := map[string]string{
		"vless_kcp":         testLocalVLESS + "type=kcp",
		"vless_h2":          testVLESSLink + "type=h2&security=tls",
		"vless_http":        testVLESSLink + "type=http&security=tls",
		"vless_quic":        testVLESSLink + "type=quic&security=tls",
		"vless_unknown":     testLocalVLESS + "type=meek",
		"vless_tcp_header":  testLocalVLESS + "type=tcp&headerType=unknown",
		"vless_security":    testVLESSLink + "security=xtls",
		"trojan_kcp":        testTrojanLink + "type=kcp",
		"trojan_grpc_typo":  testTrojanLink + "type=gprc",
		"trojan_tcp_header": testTrojanLink + "headerType=unknown",
	}
	for name, link := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := BuildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
			if err == nil || !strings.Contains(err.Error(), "is not supported") {
				t.Fatalf("BuildConfig = %v, want a refusal", err)
			}
		})
	}
}

func TestStream_EachMappedTransportReachesXray(t *testing.T) {
	for name, c := range map[string]struct{ link, network string }{
		"vless_raw":         {testLocalVLESS + "type=raw", "tcp"},
		"vless_websocket":   {testLocalVLESS + "type=websocket&path=/w", "websocket"},
		"vless_splithttp":   {testVLESSLink + "type=splithttp&security=tls", "xhttp"},
		"vless_grpc":        {testLocalVLESS + "type=grpc&serviceName=svc", "grpc"},
		"vless_httpupgrade": {testLocalVLESS + "type=httpupgrade&path=/up", "httpupgrade"},
		"trojan_tcp_plain":  {testTrojanLink + "type=tcp&headerType=none", "tcp"},
	} {
		t.Run(name, func(t *testing.T) {
			stream := buildLink(t, c.link).Config.OutboundConfigs[0].StreamSetting
			if stream.Network == nil || string(*stream.Network) != c.network {
				t.Fatalf("network = %v, want %s", stream.Network, c.network)
			}
		})
	}
}

func TestStream_SecurityIsTrimmedBeforeItIsRead(t *testing.T) {
	key := strings.Repeat("A", 43)
	for name, link := range map[string]string{
		"trojan": testTrojanLink + "security=%20reality&sni=a.example.com&pbk=" + key + "&sid=0123",
		"vless":  testVLESSLink + "security=%20reality&sni=a.example.com&pbk=" + key + "&sid=0123",
	} {
		t.Run(name, func(t *testing.T) {
			stream := buildLink(t, link).Config.OutboundConfigs[0].StreamSetting
			if stream.REALITYSettings == nil || stream.TLSSettings != nil {
				t.Fatalf("security with a space must be REALITY: %+v", stream)
			}
		})
	}
	if _, err := BuildConfig([]string{vmessShared(t, map[string]any{"tls": " reality"})}, BalancerOptions{}, RoutingProfile{}, "none"); err == nil {
		t.Fatal("vmess reality accepted without a public key")
	}
}

func TestStream_XHTTPExtraDecodedOnceAndPreservesAllFields(t *testing.T) {
	pubKey := strings.Repeat("A", 43)
	extra := `{
		"headers":{"X-Plus":"a+b=c","X-Pct":"50%off 100%25","X-Note":"привет-世界"},
		"xPaddingBytes":"100-200",
		"xPaddingObfsMode":true,
		"xPaddingKey":"pad_k",
		"xPaddingHeader":"X-Pad",
		"xPaddingMethod":"repeat-x",
		"xPaddingPlacement":"header",
		"noGRPCHeader":true,
		"scMaxEachPostBytes":"65536-131072",
		"scMinPostsIntervalMs":"10-20",
		"scMaxBufferedPosts":16,
		"scStreamUpServerSecs":"25-50",
		"xmux":{
			"maxConcurrency":"4-8",
			"cMaxReuseTimes":"16-32",
			"hMaxRequestTimes":"100-200",
			"hMaxReusableSecs":"60-120",
			"hKeepAlivePeriod":30
		},
		"downloadSettings":{
			"address":"dl.example.com",
			"port":8443,
			"network":"xhttp",
			"security":"reality",
			"realitySettings":{
				"serverName":"dl-sni.example.com",
				"fingerprint":"chrome",
				"publicKey":"` + pubKey + `",
				"shortId":"0123",
				"spiderX":"/dl+spx"
			},
			"xhttpSettings":{"path":"/down","host":"dl-host.example.com"},
			"sockopt":{"tcpKeepAliveInterval":25}
		}
	}`
	link := testVLESSLink + "type=xhttp&security=tls&path=/up&mode=stream-up&extra=" + url.QueryEscape(extra)
	res, err := BuildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	gotExtra := res.Config.OutboundConfigs[0].StreamSetting.XHTTPSettings.Extra
	if !json.Valid(gotExtra) || string(gotExtra) != extra {
		t.Fatalf("Extra changed:\ngot:  %s\nwant: %s", gotExtra, extra)
	}
	built, err := res.Config.Build()
	if err != nil {
		t.Fatalf("xray Build: %v", err)
	}
	cfg := builtXHTTP(t, built, OutboundTag)
	if cfg.Headers["X-Plus"] != "a+b=c" || cfg.Headers["X-Pct"] != "50%off 100%25" || cfg.Headers["X-Note"] != "привет-世界" {
		t.Fatalf("headers = %#v", cfg.Headers)
	}
	if !cfg.XPaddingObfsMode || cfg.XPaddingKey != "pad_k" || cfg.XPaddingHeader != "X-Pad" ||
		cfg.XPaddingMethod != "repeat-x" || cfg.XPaddingPlacement != "header" ||
		cfg.XPaddingBytes.From != 100 || cfg.XPaddingBytes.To != 200 {
		t.Fatalf("padding = %+v", cfg)
	}
	if !cfg.NoGRPCHeader || cfg.ScMaxBufferedPosts != 16 ||
		cfg.ScMaxEachPostBytes.From != 65536 || cfg.ScMaxEachPostBytes.To != 131072 ||
		cfg.ScMinPostsIntervalMs.From != 10 || cfg.ScMinPostsIntervalMs.To != 20 ||
		cfg.ScStreamUpServerSecs.From != 25 || cfg.ScStreamUpServerSecs.To != 50 {
		t.Fatalf("post settings = %+v", cfg)
	}
	if cfg.Xmux == nil || cfg.Xmux.MaxConcurrency.From != 4 || cfg.Xmux.MaxConcurrency.To != 8 ||
		cfg.Xmux.CMaxReuseTimes.From != 16 || cfg.Xmux.CMaxReuseTimes.To != 32 ||
		cfg.Xmux.HMaxRequestTimes.From != 100 || cfg.Xmux.HMaxRequestTimes.To != 200 ||
		cfg.Xmux.HMaxReusableSecs.From != 60 || cfg.Xmux.HMaxReusableSecs.To != 120 ||
		cfg.Xmux.HKeepAlivePeriod != 30 {
		t.Fatalf("xmux = %+v", cfg.Xmux)
	}
	dl := cfg.DownloadSettings
	if dl == nil || dl.Address.GetDomain() != "dl.example.com" || dl.Port != 8443 ||
		dl.SocketSettings == nil || dl.SocketSettings.TcpKeepAliveInterval != 25 {
		t.Fatalf("downloadSettings = %+v", dl)
	}
	if len(dl.SecuritySettings) == 0 {
		t.Fatal("downloadSettings missing REALITY config")
	}
	secRaw, err := dl.SecuritySettings[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	rc := secRaw.(*reality.Config)
	if rc.ServerName != "dl-sni.example.com" || rc.SpiderX != "/dl+spx" || rc.Fingerprint != "chrome" {
		t.Fatalf("downloadSettings REALITY = %+v", rc)
	}
}

func TestStream_XHTTPRejectsIncompleteDownloadAtParseTime(t *testing.T) {
	for _, tc := range []struct{ name, settings, reason string }{
		{"missing address", `{"network":"xhttp","port":443}`, "require an address"},
		{"null address", `{"address":"dl.test","Address":null,"network":"xhttp","port":443}`, "require an address"},
		{"missing port", `{"address":"dl.test","network":"xhttp"}`, "require a port"},
		{"zero port", `{"address":"dl.test","network":"xhttp","port":0}`, "require a port"},
		{"missing transport", `{"address":"dl.test","port":443}`, "require an xhttp transport"},
		{"null transport", `{"address":"dl.test","port":443,"network":"xhttp","Network":null}`, "require an xhttp transport"},
		{"different transport", `{"address":"dl.test","port":443,"network":"xhttp","method":"tcp"}`, "require an xhttp transport"},
		{"invalid TCP mask", `{"address":"dl.test","port":443,"network":"xhttp","finalmask":{"tcp":"x"}}`, "invalid xhttp settings"},
		{"invalid QUIC parameters", `{"address":"dl.test","port":443,"network":"xhttp","finalmask":{"quicParams":5}}`, "invalid xhttp settings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := testVLESSLink + "type=xhttp&extra=" + url.QueryEscape(`{"DownloadSettings":`+tc.settings+`}`)
			for _, build := range []func([]string, BalancerOptions, RoutingProfile, string) (*BuildResult, error){
				BuildConfig, BuildConfigWithManagedServerDials,
			} {
				_, err := build([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
				if err == nil || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("build error = %v, want %q", err, tc.reason)
				}
			}
		})
	}
}

func TestStream_XHTTPRejectsEnvironmentReferencesAtParseTime(t *testing.T) {
	const entry = `"address":"dl.example.test","network":"xhttp","port":443`
	const nested = `"downloadSettings":{"address":"env:GLITCH_TEST_XHTTP_HOST"}`
	for _, tc := range []struct{ name, extra string }{
		{"address", `{"downloadSettings":{"address":"env:GLITCH_TEST_XHTTP_HOST","network":"xhttp","port":443}}`},
		{"folded and escaped address", `{"DownloadSettings":{"Address":"\u0065nv:GLITCH_TEST_XHTTP_HOST","network":"xhttp","port":443}}`},
		{"overwritten address", `{"downloadSettings":{"address":"env:GLITCH_TEST_XHTTP_HOST",` + entry + `}}`},
		{"nested xhttp", `{"downloadSettings":{` + entry + `,"xhttpSettings":{` + nested + `}}}`},
		{"nested splithttp", `{"downloadSettings":{` + entry + `,"SPLITHTTPSettings":{` + nested + `}}}`},
		{"nested extra", `{"downloadSettings":{` + entry + `,"xhttpSettings":{"extra":{` + nested + `}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := testVLESSLink + "type=xhttp&extra=" + url.QueryEscape(tc.extra)
			for _, build := range []func([]string, BalancerOptions, RoutingProfile, string) (*BuildResult, error){
				BuildConfig, BuildConfigWithManagedServerDials,
			} {
				_, err := build([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
				if err == nil || !strings.Contains(err.Error(), "address does not support environment references") ||
					strings.Contains(err.Error(), "GLITCH_TEST_XHTTP") {
					t.Fatalf("build error = %v, want an environment reference refusal", err)
				}
			}
		})
	}

	buildLink(t, testLocalVLESS+"type=xhttp&extra="+url.QueryEscape(
		`{"headers":{"X-Literal":"env:example"},"downloadSettings":{`+entry+`,"path":"env:example"}}`))
}

func TestStream_XHTTPExtraAcceptsDoublyEncodedAndRejectsInvalidJSON(t *testing.T) {
	raw := `{"noGRPCHeader":true,"headers":{"X-A":"1"}}`
	doubly := testVLESSLink + "type=xhttp&security=tls&extra=" + url.QueryEscape(url.QueryEscape(raw))
	res := buildLink(t, doubly)
	if got := string(res.Config.OutboundConfigs[0].StreamSetting.XHTTPSettings.Extra); got != raw {
		t.Fatalf("doubly encoded extra = %q, want %q", got, raw)
	}

	for name, bad := range map[string]string{
		"truncated":  url.QueryEscape(`{"noGRPCHeader":`),
		"bad_escape": url.QueryEscape(`%ZZnotjson`),
		"plain_text": url.QueryEscape(`not-json`),
	} {
		t.Run(name, func(t *testing.T) {
			link := testVLESSLink + "type=xhttp&security=tls&extra=" + bad
			_, err := BuildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
			if err == nil {
				t.Fatalf("BuildConfig accepted invalid xhttp extra (%s)", name)
			}
		})
	}
}

func TestStream_QueryPreservesRawPercentSemicolonPlusAndOrdinaryLinks(t *testing.T) {
	t.Run("raw percent in extra", func(t *testing.T) {
		rawExtra := `{"headers":{"X-Pct":"50%off","X-End":"100%"}}`
		link := testVLESSLink + "type=xhttp&security=tls&path=/xh&extra=" + rawExtra
		res := buildLink(t, link)
		if got := string(res.Config.OutboundConfigs[0].StreamSetting.XHTTPSettings.Extra); got != rawExtra {
			t.Fatalf("Extra = %q, want %q", got, rawExtra)
		}
		badLink := testVLESSLink + `type=xhttp&security=tls&extra={"a":"50%off`
		if _, err := BuildConfig([]string{badLink}, BalancerOptions{}, RoutingProfile{}, "none"); err == nil {
			t.Fatal("truncated extra with raw % was silently dropped instead of refused")
		}
		badEsc := testVLESSLink + `type=xhttp&security=tls&extra=%ZZnotjson`
		if _, err := BuildConfig([]string{badEsc}, BalancerOptions{}, RoutingProfile{}, "none"); err == nil {
			t.Fatal("invalid extra with raw %ZZ was silently dropped instead of refused")
		}
	})

	t.Run("raw semicolon in extra header", func(t *testing.T) {
		rawExtra := `{"headers":{"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}}`
		link := testVLESSLink + "type=xhttp&security=tls&path=/xh&extra=" + rawExtra
		res := buildLink(t, link)
		if got := string(res.Config.OutboundConfigs[0].StreamSetting.XHTTPSettings.Extra); got != rawExtra {
			t.Fatalf("Extra = %q, want %q", got, rawExtra)
		}
	})

	t.Run("raw plus read as space", func(t *testing.T) {
		link := testVLESSLink + `type=xhttp&security=tls&path=/xh&extra={"headers":{"X-Note":"hello+world"}}`
		res := buildLink(t, link)
		want := `{"headers":{"X-Note":"hello world"}}`
		if got := string(res.Config.OutboundConfigs[0].StreamSetting.XHTTPSettings.Extra); got != want {
			t.Fatalf("Extra = %q, want %q", got, want)
		}
	})

	t.Run("path holding semicolon", func(t *testing.T) {
		ws := buildLink(t, testVLESSLink+"type=ws&security=tls&path=/a;b&host=edge.example.com")
		if got := ws.Config.OutboundConfigs[0].StreamSetting.WSSettings.Path; got != "/a;b" {
			t.Fatalf("ws path = %q, want /a;b", got)
		}
		xh := buildLink(t, testVLESSLink+"type=xhttp&security=tls&path=/x;y")
		if got := xh.Config.OutboundConfigs[0].StreamSetting.XHTTPSettings.Path; got != "/x;y" {
			t.Fatalf("xhttp path = %q, want /x;y", got)
		}
		tr := buildLink(t, testTrojanLink+"type=ws&path=/t;1&sni=edge.example.com")
		if got := tr.Config.OutboundConfigs[0].StreamSetting.WSSettings.Path; got != "/t;1" {
			t.Fatalf("trojan ws path = %q, want /t;1", got)
		}
	})

	t.Run("ordinary links unchanged", func(t *testing.T) {
		key := strings.Repeat("A", 43)
		for _, tc := range []struct {
			name, link, network, security, sni, path string
		}{
			{"vless_ws_tls", testVLESSLink + "type=ws&security=tls&sni=edge.example.com&host=edge.example.com&path=%2Fws%3Fed%3D2048&alpn=http/1.1&fp=chrome", "websocket", "tls", "edge.example.com", "/ws?ed=2048"},
			{"vless_grpc_reality", testVLESSLink + "type=grpc&security=reality&sni=real.example.com&pbk=" + key + "&sid=0123&serviceName=svc&fp=chrome", "grpc", "reality", "real.example.com", ""},
			{"vless_httpupgrade", testVLESSLink + "type=httpupgrade&security=tls&sni=up.example.com&path=/up&host=up.example.com", "httpupgrade", "tls", "up.example.com", "/up"},
			{"vless_xhttp_encoded", testVLESSLink + "type=xhttp&security=tls&sni=xh.example.com&path=/xh&mode=auto&extra=" + url.QueryEscape(`{"noGRPCHeader":true}`), "xhttp", "tls", "xh.example.com", "/xh"},
			{"trojan_tls_ws", testTrojanLink + "type=ws&security=tls&sni=tr.example.com&path=/tr&pcs=" + testPin, "websocket", "tls", "tr.example.com", "/tr"},
			{"vmess_uri_ws", "vmess://" + testVMessUUID + "@203.0.113.5:443?type=ws&security=tls&sni=vm.example.com&path=/vm&encryption=aes-128-gcm", "websocket", "tls", "vm.example.com", "/vm"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stream := buildLink(t, tc.link).Config.OutboundConfigs[0].StreamSetting
				if stream.Network == nil || string(*stream.Network) != tc.network || stream.Security != tc.security {
					t.Fatalf("network=%v security=%q", stream.Network, stream.Security)
				}
				switch tc.security {
				case "tls":
					if stream.TLSSettings == nil || stream.TLSSettings.ServerName != tc.sni {
						t.Fatalf("tls sni = %+v, want %q", stream.TLSSettings, tc.sni)
					}
				case "reality":
					if stream.REALITYSettings == nil || stream.REALITYSettings.ServerName != tc.sni {
						t.Fatalf("reality sni = %+v, want %q", stream.REALITYSettings, tc.sni)
					}
				}
				switch tc.network {
				case "websocket":
					if stream.WSSettings.Path != tc.path {
						t.Fatalf("ws path = %q, want %q", stream.WSSettings.Path, tc.path)
					}
				case "httpupgrade":
					if stream.HTTPUPGRADESettings.Path != tc.path {
						t.Fatalf("httpupgrade path = %q, want %q", stream.HTTPUPGRADESettings.Path, tc.path)
					}
				case "xhttp":
					if stream.XHTTPSettings.Path != tc.path || string(stream.XHTTPSettings.Extra) != `{"noGRPCHeader":true}` {
						t.Fatalf("xhttp = %+v", stream.XHTTPSettings)
					}
				}
			})
		}
	})
}
