package xrayconfig

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	xrayConf "github.com/xtls/xray-core/infra/conf"
)

func TestManagedServerDialsPreserveProtocolIdentityWithoutSystemDNS(t *testing.T) {
	const entry = "entry.test"
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	restore := lookupIPv4
	defer func() { lookupIPv4 = restore }()
	lookupIPv4 = func(context.Context, string) ([]net.IP, error) {
		t.Error("managed config called the device resolver")
		return nil, errors.New("no answer")
	}
	for _, test := range []struct {
		name, link, sni, authority string
	}{
		{"VLESS implicit", "vless://" + id + "@" + entry + ":443?security=tls", entry, ""},
		{"VLESS WS", "vless://" + id + "@" + entry + ":443?security=tls&type=ws&host=edge.test&sni=cert.test", "cert.test", "edge.test"},
		{"VMess implicit", "vmess://" + id + "@" + entry + ":443?security=tls", entry, ""},
		{"VMess WS", "vmess://" + id + "@" + entry + ":443?security=tls&type=ws&host=edge.test", "edge.test", "edge.test"},
		{"Trojan implicit", "trojan://fixture@" + entry + ":443", entry, ""},
		{"Trojan explicit", "trojan://fixture@" + entry + ":443?sni=cert.test", "cert.test", ""},
		{"HTTPS implicit", "https://fixture:secret@" + entry + ":443", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			res, err := BuildConfigWithManagedServerDials([]string{test.link}, BalancerOptions{}, routing.Profile{}, "none")
			if err != nil {
				t.Fatal(err)
			}
			ob := &res.Config.OutboundConfigs[0]
			if target := res.ServerDials[ob.Tag]; target.Host != entry || target.Link != test.link || len(res.DialIPv4s) != 0 {
				t.Fatalf("managed target = %+v, route exclusions = %v", target, res.DialIPv4s)
			}
			if err := MarkManagedServerDial(ob, "fixture", ""); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(*ob.Settings), entry) || ob.StreamSetting.TLSSettings.ServerName != test.sni {
				t.Fatalf("server or TLS identity changed: SNI = %q", ob.StreamSetting.TLSSettings.ServerName)
			}
			if ws := ob.StreamSetting.WSSettings; ws != nil && ws.Host != test.authority {
				t.Fatalf("WebSocket authority = %q", ws.Host)
			}
		})
	}
	for _, sni := range []string{"", "cert.test"} {
		link := "vless://" + id + "@" + entry + ":443?security=reality&pbk=" + strings.Repeat("A", 43) + "&sni=" + sni
		res, err := BuildConfigWithManagedServerDials([]string{link}, BalancerOptions{}, routing.Profile{}, "none")
		if err != nil {
			t.Fatal(err)
		}
		ob := &res.Config.OutboundConfigs[0]
		if err := MarkManagedServerDial(ob, "fixture", ""); err != nil {
			t.Fatal(err)
		}
		if got := ob.StreamSetting.REALITYSettings.ServerName; got != sni || !strings.Contains(string(*ob.Settings), entry) {
			t.Fatalf("REALITY identity = %q", got)
		}
	}
	ech := "vmess://" + id + "@" + entry + ":443?security=tls&ech=" + url.QueryEscape("https://resolver.test/query")
	res, err := BuildConfigWithManagedServerDials([]string{ech}, BalancerOptions{}, routing.Profile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkManagedServerDial(&res.Config.OutboundConfigs[0], "fixture", ""); !errors.Is(err, owntraffic.Unsupported) {
		t.Fatalf("dynamic ECH = %v", err)
	}
}

func TestManagedXHTTPRejectsFoldedDownloadKeys(t *testing.T) {
	const exact = `{"downloadSettings":{"address":"dl.test","port":443,"network":"xhttp","method":"xhttp","security":"tls","finalmask":{},"tlsSettings":{"echConfigList":""},"sockopt":{"dialerProxy":"","domainStrategy":"","addressPortStrategy":"","penetrate":false,"interface":""}}}`
	for _, key := range []string{
		"downloadSettings", "address", "port", "network", "method", "finalmask", "security", "tlsSettings", "echConfigList", "sockopt",
		"dialerProxy", "domainStrategy", "addressPortStrategy", "penetrate", "interface",
	} {
		t.Run(key, func(t *testing.T) {
			extra := strings.Replace(exact, `"`+key+`"`, `"`+strings.ToUpper(key[:1])+key[1:]+`"`, 1)
			switch key {
			case "address":
				extra = strings.Replace(exact, `"address":"dl.test"`, `"address":"dl.test","Address":"other.test"`, 1)
			case "port":
				extra = strings.Replace(exact, `"port":443`, `"port":443,"Port":8443`, 1)
			}
			link := "vless://01234567-89ab-cdef-0123-456789abcdef@127.0.0.1:443?type=xhttp&extra=" + url.QueryEscape(extra)
			managed, err := BuildConfigWithManagedServerDials([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
			if err != nil {
				t.Fatal(err)
			}
			ob := &managed.Config.OutboundConfigs[0]
			if err := MarkManagedServerDial(ob, "up-marker", "down-marker"); !errors.Is(err, owntraffic.Unsupported) {
				t.Fatalf("managed socket marking = %v, want Unsupported", err)
			}
			// The legacy config still passes the variant to xray.
			legacy, err := BuildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
			if err != nil {
				t.Fatal(err)
			}
			if got := string(legacy.Config.OutboundConfigs[0].StreamSetting.XHTTPSettings.Extra); got != extra {
				t.Fatalf("legacy extra = %s, want %s", got, extra)
			}
			if _, err := legacy.Config.Build(); err != nil {
				t.Fatalf("legacy config rejected the case variant: %v", err)
			}
		})
	}
}

func TestManagedXHTTPDownloadIPv6Literal(t *testing.T) {
	const extra = `{"downloadSettings":{"address":"2001:db8::1","port":443,"network":"xhttp"}}`
	link := testLocalVLESS + "type=xhttp&extra=" + url.QueryEscape(extra)
	res, err := BuildConfigWithManagedServerDials([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	host, _, _, err := XHTTPDownloadDial(&res.Config.OutboundConfigs[0])
	if host != "2001:db8::1" || err != nil {
		t.Fatalf("download host = %q, %v, want the bare IPv6 literal", host, err)
	}
}

func TestManagedXHTTPValidatesDownloadTransport(t *testing.T) {
	const link = "vless://01234567-89ab-cdef-0123-456789abcdef@127.0.0.1:443?type=xhttp&extra="
	for _, tc := range []struct {
		name, settings string
		want           error
	}{
		{"socket mask", `{"address":"dl.test","port":443,"network":"xhttp","finalmask":{"udp":[{}]}}`, owntraffic.Unsupported},
		{"QUIC parameters", `{"address":"dl.test","port":443,"method":"splithttp","finalmask":{"quicParams":{}}}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := `{"downloadSettings":` + tc.settings + `}`
			res, err := BuildConfigWithManagedServerDials([]string{link + url.QueryEscape(extra)}, BalancerOptions{}, RoutingProfile{}, "none")
			if err != nil {
				t.Fatal(err)
			}
			if err := MarkManagedServerDial(&res.Config.OutboundConfigs[0], "up-marker", "down-marker"); !errors.Is(err, tc.want) {
				t.Fatalf("managed download marking = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestManagedXHTTPPreservesExtraMarksDownloadSettingsAndAllowsAllTransports(t *testing.T) {
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	pubKey := strings.Repeat("A", 43)
	for _, link := range []string{
		"vless://" + id + "@entry.test:443?type=tcp&security=tls",
		"vless://" + id + "@entry.test:443?type=raw&security=tls",
		"vless://" + id + "@entry.test:443?type=ws&security=tls&path=/w",
		"vless://" + id + "@entry.test:443?type=grpc&security=tls&serviceName=s",
		"vless://" + id + "@entry.test:443?type=httpupgrade&security=tls&path=/u",
		"vless://" + id + "@entry.test:443?type=xhttp&security=tls&path=/x",
		"vless://" + id + "@entry.test:443?type=xhttp&security=tls&alpn=h3&path=/h3",
	} {
		res, err := BuildConfigWithManagedServerDials([]string{link}, BalancerOptions{}, routing.Profile{}, "none")
		if err != nil {
			t.Fatalf("%s: %v", link, err)
		}
		if err := MarkManagedServerDial(&res.Config.OutboundConfigs[0], "fixture", ""); err != nil {
			t.Fatalf("%s: MarkManagedServerDial = %v", link, err)
		}
		if _, err := res.Config.Build(); err != nil {
			t.Fatalf("%s: xray Build = %v", link, err)
		}
	}

	extra := `{"headers":{"X-Tok":"a+b%25c"},"noGRPCHeader":true,"xPaddingBytes":"100-200","xmux":{"maxConcurrency":"2-4"},"downloadSettings":{"address":"dl.test","port":8443,"network":"xhttp","security":"reality","realitySettings":{"serverName":"dl-sni.test","fingerprint":"chrome","publicKey":"` + pubKey + `","shortId":"0123"},"xhttpSettings":{"path":"/down"},"sockopt":{"domainStrategy":"UseIP","addressPortStrategy":"SrvPortOnly","dialerProxy":"other","tcpKeepAliveInterval":20}}}`
	link := "vless://" + id + "@entry.test:443?type=xhttp&security=tls&path=/up&mode=stream-up&extra=" + url.QueryEscape(extra)
	res, err := BuildConfigWithManagedServerDials([]string{link}, BalancerOptions{}, routing.Profile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	ob := &res.Config.OutboundConfigs[0]
	if err := MarkManagedServerDial(ob, "up-marker", "dl-marker"); err != nil {
		t.Fatal(err)
	}
	if _, err := res.Config.Build(); err != nil {
		t.Fatalf("xray Build = %v", err)
	}
	var got struct {
		Headers          map[string]string `json:"headers"`
		NoGRPCHeader     bool              `json:"noGRPCHeader"`
		XPaddingBytes    string            `json:"xPaddingBytes"`
		DownloadSettings struct {
			Address         string            `json:"address"`
			Security        string            `json:"security"`
			RealitySettings map[string]string `json:"realitySettings"`
			Sockopt         map[string]any    `json:"sockopt"`
		} `json:"downloadSettings"`
	}
	if err := json.Unmarshal(ob.StreamSetting.XHTTPSettings.Extra, &got); err != nil {
		t.Fatal(err)
	}
	if got.Headers["X-Tok"] != "a+b%25c" || !got.NoGRPCHeader || got.XPaddingBytes != "100-200" {
		t.Fatalf("extra fields lost: %+v", got)
	}
	dl := got.DownloadSettings
	if dl.Address != "dl.test" || dl.Security != "reality" || dl.RealitySettings["serverName"] != "dl-sni.test" {
		t.Fatalf("downloadSettings identity changed: %+v", dl)
	}
	if dl.Sockopt["interface"] != "dl-marker" || dl.Sockopt["dialerProxy"] != nil ||
		dl.Sockopt["domainStrategy"] != nil || dl.Sockopt["addressPortStrategy"] != nil ||
		dl.Sockopt["tcpKeepAliveInterval"] != float64(20) {
		t.Fatalf("downloadSettings sockopt = %+v", dl.Sockopt)
	}

	dlECH := `{"downloadSettings":{"address":"dl.test","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"dl.test","echConfigList":"https://resolver.test/dns-query"}}}`
	echLink := "vless://" + id + "@entry.test:443?type=xhttp&security=tls&extra=" + url.QueryEscape(dlECH)
	resECH, err := BuildConfigWithManagedServerDials([]string{echLink}, BalancerOptions{}, routing.Profile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkManagedServerDial(&resECH.Config.OutboundConfigs[0], "up", "dl"); !errors.Is(err, owntraffic.Unsupported) {
		t.Fatalf("MarkManagedServerDial downloadSettings dynamic ECH = %v, want Unsupported", err)
	}
}

func TestManagedNamedChainKeepsHopOrderWithoutPinningRoutes(t *testing.T) {
	prof := namedProfile(routing.Route{To: "c1", Match: []string{"full:chain.test"}})
	res, err := BuildConfigWithManagedServerDials([]string{poolLink}, BalancerOptions{}, prof, "none")
	if err != nil {
		t.Fatal(err)
	}
	for i, via := range []string{"", "rc-c1-0", "rc-c1-1"} {
		tag := "rc-c1-" + string(rune('0'+i))
		if target := res.ServerDials[tag]; target.Host == "" || target.Via != via {
			t.Fatalf("%s = %+v", tag, target)
		}
		if legacy := dialerProxyOf(outboundByTag(t, res.Config, tag)); legacy != "" {
			t.Fatalf("%s could bypass its managed dial with %q", tag, legacy)
		}
	}
	if len(res.DialIPv4s) != 0 {
		t.Fatalf("managed configuration pinned routes: %v", res.DialIPv4s)
	}
}

func TestManagedHTTPSProxyIsolatedFromXrayHTTP2Cache(t *testing.T) {
	const entry = "entry.test"
	const alias = "private-alias.invalid"
	for _, sni := range []string{"", "identity.test"} {
		res, err := BuildConfigWithManagedServerDials([]string{"https://fixture:secret@" + entry + ":443?sni=" + sni}, BalancerOptions{}, routing.Profile{}, "none")
		if err != nil {
			t.Fatal(err)
		}
		ob := &res.Config.OutboundConfigs[0]
		if err := IsolateManagedHTTPProxy(ob, entry, alias); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(*ob.Settings), `"address":"`+alias+`"`) {
			t.Fatal("proxy destination still shares the legacy connection cache")
		}
		want := sni
		if want == "" {
			want = entry
		}
		tls := ob.StreamSetting.TLSSettings
		if tls.ServerName != want || tls.ALPN == nil || len(*tls.ALPN) != 1 || (*tls.ALPN)[0] != "http/1.1" {
			t.Fatalf("proxy TLS settings have SNI %q and ALPN %v", tls.ServerName, tls.ALPN)
		}
	}
}

func TestManagedWebSocketRefusesBrowserDialerEnvBeforeReload(t *testing.T) {
	t.Setenv("XRAY_BROWSER_DIALER", "127.0.0.1:0")
	const link = "vmess://01234567-89ab-cdef-0123-456789abcdef@entry.test:443?type=ws"
	res, err := BuildConfigWithManagedServerDials([]string{link}, BalancerOptions{}, routing.Profile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkManagedServerDial(&res.Config.OutboundConfigs[0], "fixture", ""); !errors.Is(err, owntraffic.Unsupported) {
		t.Fatalf("late browser dialer environment was accepted: %v", err)
	}
}

func interfaceOf(ob xrayConf.OutboundDetourConfig) string {
	if ob.StreamSetting == nil || ob.StreamSetting.SocketSettings == nil {
		return ""
	}
	return ob.StreamSetting.SocketSettings.Interface
}

// A server's own dial leaves through the physical adapter whatever its
// address family; a hop after the first dials through the hop before it.
func TestServerDials_LeaveThroughThePhysicalInterface(t *testing.T) {
	resolveAs(t, map[string]string{"one.example": "192.0.2.11", "two.example": "192.0.2.12"})
	prof := namedProfile(
		routing.Route{To: "s1", Match: []string{"full:a.example"}},
		routing.Route{To: "g1", Match: []string{"full:b.example"}},
		routing.Route{To: "c1", Match: []string{"full:c.example"}},
	)
	prof.DirectInterface = "Ethernet"
	v6Link := "ss://chacha20-ietf-poly1305:pw@[2001:db8::7]:8388#six"
	res, err := BuildConfig([]string{v6Link, poolLink}, BalancerOptions{}, prof, "none")
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"proxy-0", "proxy-1", "rt-s1", "rg-g1-0", "rg-g1-1", "rc-c1-0"} {
		if got := interfaceOf(outboundByTag(t, res.Config, tag)); got != "Ethernet" {
			t.Errorf("%s: interface %q", tag, got)
		}
	}
	for _, tag := range []string{"rc-c1-1", "rc-c1-2"} {
		if got := interfaceOf(outboundByTag(t, res.Config, tag)); got != "" {
			t.Errorf("%s: a later hop bound to %q", tag, got)
		}
	}
}

func TestServerDials_UnboundWithoutAPhysicalInterface(t *testing.T) {
	res, err := BuildConfig([]string{poolLink}, BalancerOptions{}, routing.Profile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	if got := interfaceOf(outboundByTag(t, res.Config, OutboundTag)); got != "" {
		t.Errorf("interface %q", got)
	}
}

func TestServerDials_LoopbackServerStaysUnbound(t *testing.T) {
	prof := routing.Profile{DirectInterface: "Ethernet"}
	for _, link := range []string{"ss://chacha20-ietf-poly1305:pw@127.0.0.5:8388#local", "ss://chacha20-ietf-poly1305:pw@[::1]:8388#local"} {
		res, err := BuildConfig([]string{link}, BalancerOptions{}, prof, "none")
		if err != nil {
			t.Fatal(err)
		}
		if got := interfaceOf(outboundByTag(t, res.Config, OutboundTag)); got != "" {
			t.Errorf("%s: interface %q", link, got)
		}
	}
}
