//go:build !no_xray

package xrayconfig

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport/internet/kcp"
)

func storedXray(items ...string) string {
	return "xray://" + base64.RawURLEncoding.EncodeToString([]byte("["+strings.Join(items, ",")+"]"))
}

const documentVLESS = `{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"` + testVMessUUID + `","encryption":"none"}`
const documentRelay = `{"protocol":"shadowsocks","settings":{"servers":[{"address":"entry.example","port":443,"method":"aes-128-gcm","password":"pw"}]}}`

func TestDocumentGate(t *testing.T) {
	for _, field := range []string{
		`"tlsSettings":{"certificates":[{"certificateFile":"hidden"}]}`,
		`"tlsSettings":{"certificates":[{"KeyFile":"hidden"}]}`,
		`"security":"tls","tlsSettings":{"echConfigList":"AAAA"}`,
		`"security":"tls","tlsSettings":{"echConfigList":"hidden+ftp://hidden/"}`,
		`"security":"tls","tlsSettings":{"allowInsecure":true}`,
		`"finalmask":{"tcp":[{"type":"realm"}]}`,
		`"finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"rand":2147483647}]]}}]}`,
		`"sockopt":{"dialerProxy":"hidden"}`,
		`"tlsSettings":{"echSockopt":{"dialerProxy":"hidden"}}`,
		`"security":"reality","realitySettings":{"dest":"hidden"}`,
		`"unknown":["\u0065nv:hidden"]`,
		`"network":"xhttp","xhttpSettings":{"sessionIDTable":"hidden","sessionIDLength":"1-2147483647"}`,
	} {
		for _, stream := range []string{"{" + field + "}", `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"localhost","port":80,"network":"xhttp",` + strings.Replace(field, `"network":"xhttp",`, "", 1) + "}}}}"} {
			rejectDocument(t, documentVLESS+`,"streamSettings":`+stream+"}")
		}
	}
	for _, item := range []string{
		documentVLESS + `,"proxySettings":{"tag":"hidden"}}`,
		`{"protocol":"vmess","settings":{"address":"localhost","port":1,"id":"` + testVMessUUID + `","security":"aes-256-gcm"}}`,
		documentVLESS + `,"streamSettings":{"method":"xdrive"}}`,
		documentVLESS[:len(documentVLESS)-1] + `,"flow":"xtls-rprx-vision"},"streamSettings":{"security":"tls","tcpSettings":{"header":{"type":"HTTP"}}}}`,
		`{"protocol":"freedom","settings":{"fragment":{"packets":"tlshello","length":"10-20","interval":"1-2"}}}`,
		documentVLESS + `,"streamSettings":{"tcpSettings":{"header":{"type":"http","request":{"path":["/` + strings.Repeat("x", 9000) + `"]}}}}}`,
		documentVLESS + `,"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"echConfigList":"hidden"}}}`,
		`{"protocol":"http","settings":{"address":"localhost","port":1,"headers":{"X-Source":"{{.Source}}"}}}`,
		documentVLESS + `,"streamSettings":{"network":"masque"}}`,
		documentVLESS + `,"streamSettings":{"network":"xhttp","xhttpSettings":{"downloadSettings":{"network":"xhttp","address":"/hidden","port":80}}}}`,
		documentVLESS + `,"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}`,
		documentVLESS + `,"streamSettings":{"security":"reality","realitySettings":{"target":null,"password":"hidden"}}}`,
		documentVLESS + `,"streamSettings":{"network":"xhttp","xhttpSettings":{"extra":{"sessionTable":"abc","sessionLength":"1-2147483647"}}}}`,
		`{"protocol":"vless","settings":{"address":"127.0.0.1","port":1,"id":"user","testseed":[1,0,1,0]}}`,
		`{"protocol":"socks","settings":{"address":"localhost","port":65536}}`,
		`{"protocol":"wireguard","settings":{"address":["10.0.0.1"],"peers":[null]}}`,
		`{"protocol":"freedom","settings":{"fragment":{"length":"2","interval":"1"},"noises":{}}}`,
		`{"protocol":"freedom","settings":{"noises":[{"type":"rand","applyTo":"ipv4","packet":"3"}]}}`,
		`{"protocol":"trojan","settings":{"servers":[{},{}]}}`,
		`{"protocol":"socks","settings":{"address":"env:hidden","port":1}}`,
		`{"protocol":"http","settings":{"address":"hidden","port":0}}`,
		`{"protocol":"vless","settings":{"address":"127.0.0.1","port":1,"id":"user","encryption":"hidden"}}`,
		`{"protocol":"freedom","settings":{"redirect":"hidden"}}`,
		`{"protocol":"dns","settings":{"address":"hidden","port":1}}`,
		`{"protocol":"hidden","settings":{"address":"localhost","port":1}}`,
	} {
		rejectDocument(t, item)
	}
}

func TestDocumentWireGuardUsesOnlyTheUserStack(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
	item := `{"protocol":"wireguard","settings":{"noKernelTun":false,"isClient":false,"remoteDNS":["hidden"],"secretKey":"` + key + `","peers":[{"endpoint":"127.0.0.1:51820","publicKey":"` + key + `"}]}}`
	res, err := BuildConfigResolvingAtDial(storedXray(item))
	if err != nil {
		t.Fatal(err)
	}
	raw := string(*res.Config.OutboundConfigs[0].Settings)
	if !strings.Contains(raw, `"noKernelTun":true`) || strings.Contains(raw, "hidden") || strings.Contains(raw, `"isClient":false`) {
		t.Fatal("untrusted WireGuard device options")
	}
	rejectDocument(t, strings.Replace(item, "127.0.0.1:51820", `127.0.0.1:51820\nlisten_port=1`, 1))
	rejectDocument(t, strings.Replace(item, "peers", `mtu":2147483647,"peers`, 1))
}

func rejectDocument(t *testing.T, item string) {
	t.Helper()
	rejectDocumentLink(t, storedXray(item))
	rejectDocumentLink(t, storedXray(documentVLESS+"}", item))
}

func rejectDocumentLink(t *testing.T, link string) {
	t.Helper()
	_, err := CheckLink(link, "")
	_, buildErr := BuildConfigResolvingAtDial(link)
	for _, e := range []error{err, buildErr} {
		if e == nil || strings.Contains(e.Error(), "hidden") || strings.Contains(e.Error(), link) {
			payload, _ := base64.RawURLEncoding.DecodeString(link[len("xray://"):])
			t.Errorf("unsafe document or error (%v) for %s", e, payload)
			return
		}
	}
}

func TestDocumentLegacyMuxAndAnonymousServer(t *testing.T) {
	link := storedXray(documentVLESS+`,"mux":{"enabled":true,"concurrency":-1,"xudpConcurrency":5}}`,
		`{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080,"users":[]}]}}`)
	res, err := BuildConfigResolvingAtDial(link)
	if err != nil {
		t.Fatal(err)
	}
	settings := string(*res.Config.OutboundConfigs[0].Settings)
	if !strings.Contains(settings, `"xudpConcurrency":5`) || strings.Contains(settings, `"concurrency":-1`) {
		t.Fatal("legacy multiplex was not normalized")
	}
}

func TestDocumentLegacyMuxOverXHTTPKeepsOnlyXUDP(t *testing.T) {
	for _, outbound := range []string{
		documentVLESS,
		`{"protocol":"vmess","settings":{"address":"127.0.0.1","port":443,"id":"` + testVMessUUID + `"}`,
	} {
		for network, want := range map[string][2]int32{"tcp": {8, 5}, "xhttp": {0, 5}, "splithttp": {0, 5}} {
			res, err := BuildConfigResolvingAtDial(storedXray(outbound + `,"streamSettings":{"network":"` + network + `"},"mux":{"enabled":true,"xudpConcurrency":5}}`))
			if err != nil {
				t.Fatal(err)
			}
			built, err := res.Config.OutboundConfigs[0].Build()
			if err != nil {
				t.Fatal(err)
			}
			settings, err := built.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			mux := settings.(interface{ GetMultiplex() *vless.Multiplex }).GetMultiplex()
			if got := [2]int32{mux.GetConcurrency(), mux.GetXudpConcurrency()}; got != want {
				t.Errorf("%T over %s: TCP and XUDP pools %v, want %v", settings, network, got, want)
			}
		}
	}
}

func TestDocumentPoolDropsTheEntireUnresolvedChain(t *testing.T) {
	relay := strings.Replace(documentVLESS+"}", "127.0.0.1", "public.example.org", 1)
	chain := storedXray(documentRelay, relay)
	res, err := buildConfig([]string{chain, poolLink}, BalancerOptions{}, RoutingProfile{}, "none", keepHost)
	if err != nil {
		t.Fatal(err)
	}
	if res.LeftOut != 1 || len(res.Config.OutboundConfigs) != 1 || res.Config.OutboundConfigs[0].Tag != "proxy-1" {
		t.Fatalf("expected just proxy-1, left out %d, tags %v, outbounds %d", res.LeftOut, res.OutboundTags, len(res.Config.OutboundConfigs))
	}
}

func TestVMess_LinkAndDocumentSendOneCipher(t *testing.T) {
	for named, sent := range map[string]string{
		"none": "auto", "zero": "auto", "aes-128-cfb": "auto", "aes-128-gcm": "aes-128-gcm", " ChaCha20-Poly1305 ": "chacha20-poly1305",
	} {
		for _, link := range []string{
			vmessShared(t, map[string]any{"scy": named}),
			storedXray(`{"protocol":"vmess","settings":{"address":"127.0.0.1","port":443,"id":"` + testVMessUUID + `","security":"` + named + `"}}`),
		} {
			if got := string(*buildLink(t, link).Config.OutboundConfigs[0].Settings); !strings.Contains(got, `"security":"`+sent+`"`) {
				t.Errorf("%q is sent as %s, want %s", named, got, sent)
			}
		}
	}
}

func TestDocumentHTTPRelayNeedsAStream(t *testing.T) {
	const relay = `{"protocol":"http","settings":{"address":"127.0.0.1","port":80}}`
	for _, stream := range []string{
		`{"network":"kcp"}`,
		`{"network":"xhttp","xhttpSettings":{"downloadSettings":{"address":"127.0.0.1","port":443,"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h3"]}}}}`,
	} {
		link := storedXray(documentVLESS+`,"streamSettings":`+stream+"}", relay)
		if _, err := CheckLink(link, ""); err == nil {
			t.Error("HTTP cannot carry a UDP leg")
		}
	}
	for link, carried := range map[string]bool{
		testLocalVLESS + "type=tcp":                        true,
		testLocalVLESS + "type=xhttp&security=tls":         true,
		testLocalVLESS + "type=kcp":                        false,
		testLocalVLESS + "type=xhttp&security=tls&alpn=h3": false,
		testHysteria2: false,
	} {
		profile := namedProfile(routing.Route{To: "c1", Match: []string{"full:c.example"}})
		profile.Targets.Servers[0].Link = storedXray(relay)
		profile.Targets.Servers[1].Link = link
		_, err := BuildConfig([]string{poolLink}, BalancerOptions{}, profile, "none")
		if carried != (err == nil) || err != nil && !strings.Contains(err.Error(), "an HTTP proxy cannot relay a UDP transport") {
			t.Errorf("%s behind an HTTP hop: %v", link, err)
		}
	}
}

func TestDocumentDownloadKeepsBareIPv6(t *testing.T) {
	item := documentVLESS + `,"streamSettings":{"network":"xhttp","xhttpSettings":{"downloadSettings":{"network":"xhttp","address":"[fd00::1]","port":443}}}}`
	res, err := BuildManagedProbe(storedXray(item))
	if err != nil {
		t.Fatal(err)
	}
	if host, _, _, err := XHTTPDownloadDial(&res.Config.OutboundConfigs[0]); host != "fd00::1" || err != nil {
		t.Fatal("expected bare download address")
	}
}

func TestDocumentKeepsServerSettingsOnly(t *testing.T) {
	const opts = `{"interface":"local","mark":2,"tproxy":"tproxy","customSockopt":[{}],"domainStrategy":"UseIP","addressPortStrategy":"srv","tcpKeepAliveIdle":10}`
	item := `{"protocol":"VLESS","tag":"direct","sendThrough":"local","api":{},"stats":{},"inbounds":[{}],"unknown":true,"settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + testVMessUUID + `","flow":"xtls-rprx-vision","reverse":{"tag":"local"}}]}]},"mux":{"enabled":true,"concurrency":4,"xudpConcurrency":2},"streamSettings":{"security":"tls","TLSSettings":{"masterKeyLog":"local","echSockopt":` + opts + `},"Sockopt":` + opts + `}}`
	res, err := BuildConfigResolvingAtDial(storedXray(item))
	if err != nil {
		t.Fatal(err)
	}
	ob := res.Config.OutboundConfigs[0]
	if !res.VisionTags[OutboundTag] || ob.Tag != OutboundTag || ob.SendThrough != nil || ob.LegacyMux != nil || strings.Contains(string(*ob.Settings), "reverse") || !strings.Contains(string(*ob.Settings), `"xudpConcurrency":2`) {
		t.Fatal("wrong settings, tag or mux")
	}
	s := ob.StreamSetting
	if s.TLSSettings.MasterKeyLog != "" || s.SocketSettings.TCPKeepAliveIdle != 10 {
		t.Fatal("socket or log options")
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "local") || strings.Contains(string(raw), "UseIP") || strings.Contains(string(raw), `"mark":2`) || strings.Contains(string(raw), `:"tproxy"`) {
		t.Fatal("device options left in stream")
	}
}

func TestDocumentChainsInPoolAndNamedHops(t *testing.T) {
	exit := documentVLESS + `,"streamSettings":{"method":"splithttp","sockopt":{"penetrate":true},"splitHTTPSettings":{"extra":{"sessionPlacement":"header","sessionKey":"X-ID","downloadSettings":{"network":"xhttp","address":"down.lan","port":443,"sockopt":{"interface":"local","mark":9}}}}}}`
	link := storedXray(exit, documentRelay)
	if later, err := CheckLink(link, ""); err != nil || !later {
		t.Fatalf("later hop %t, %v", later, err)
	}
	profile := namedProfile(routing.Route{To: "c1", Match: []string{"full:test.example"}}, routing.Route{To: "g1", Match: []string{"full:group.example"}})
	profile.Targets.Servers[1].Link = link
	var asked []string
	res, err := BuildConfigPreResolvedBy([]string{link, poolLink}, BalancerOptions{}, profile, "none", func(_ context.Context, host string) ([]net.IP, error) { asked = append(asked, host); return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, []string{"entry.example", "one.example", "one.example", "entry.example"}) {
		t.Fatalf("lookups %v", asked)
	}
	for _, tag := range []string{"proxy-0", "rc-c1-1", "rg-g1-1"} {
		ob := outboundByTag(t, res.Config, tag)
		via := dialerProxyOf(ob)
		if via == "" || strings.HasPrefix(via, "proxy-") || strings.HasPrefix(via, "rg-") {
			t.Fatal("relay selected as a server")
		}
		relay := outboundByTag(t, res.Config, via)
		if (tag == "rc-c1-1") != (dialerProxyOf(relay) == "rc-c1-0") {
			t.Fatal("lost outer chain")
		}
		xh := ob.StreamSetting.XHTTPSettings
		if xh.SessionIDPlacement != "header" || xh.SessionIDKey != "X-ID" || xh.DownloadSettings.SocketSettings.DialerProxy != via {
			t.Fatal("download bypassed relay or lost session options")
		}
	}
	managed, err := BuildConfigWithManagedServerDials([]string{link}, BalancerOptions{}, profile, "none")
	if err != nil {
		t.Fatal(err)
	}
	target := managed.ServerDials["rc-c1-1"]
	if managed.ServerDials[target.Via].Via != "rc-c1-0" {
		t.Fatal("managed chain truncated")
	}
	ob := outboundByTag(t, managed.Config, target.Tag)
	if host, _, _, err := XHTTPDownloadDial(&ob); err != nil || host != "down.lan" {
		t.Fatal("unmanaged download")
	}
	if err := MarkManagedServerDial(&ob, "up", "down"); err != nil || ob.StreamSetting.XHTTPSettings.DownloadSettings.SocketSettings.Interface != "down" || ob.StreamSetting.SocketSettings.Penetrate {
		t.Fatal("missing separate download marker")
	}
}

func TestDocumentOldKCP(t *testing.T) {
	res, err := BuildConfigResolvingAtDial(storedXray(documentVLESS + `,"streamSettings":{"network":"kcp","kcpSettings":{"seed":"key","header":{"type":"wechat-video"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res.Config.OutboundConfigs[0].StreamSetting.FinalMask)
	if !strings.Contains(string(raw), "mkcp-legacy") {
		t.Fatal("legacy mask lost")
	}
}

// A server needs none of what its transport and security do not use, nor a
// fragment or a noise that cannot be made.
func TestDocumentLeavesOutWhatIsNotUsed(t *testing.T) {
	for _, stream := range []string{
		`{"finalmask":{"udp":[{"type":"udphop","settings":{"mode":"intervalLocal"}}]}}`,
		`{"finalmask":{"udp":[{"type":"realm","settings":{}}]}}`,
		`{"finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"1-3","length":"100-200","delay":"10000-20000"}}]}}`,
		`{"finalmask":{"tcp":[{"type":"fragment","settings":{"length":"1","delay":"2","unknown":1}}]}}`,
		`{"network":"kcp","finalmask":{"udp":[{"type":"noise","settings":{"noise":[{"script":"file"}]}}]}}`,
		`{"tlsSettings":{"allowInsecure":true}}`,
		`{"security":"none","realitySettings":{"dest":""},"xhttpSettings":{"host":"a b"}}`,
		`{"security":"reality","realitySettings":{"serverName":"a.example","publicKey":"Vl19HfL05ZncotJbmutyz3Pq3OnDgD8NFaoeTP4L4NQ"},"tlsSettings":{"allowInsecure":true}}`,
	} {
		s := documentStreamOf(t, stream)
		if s.FinalMask != nil && len(s.FinalMask.Tcp)+len(s.FinalMask.Udp) != 0 || s.TLSSettings != nil || s.XHTTPSettings != nil {
			t.Errorf("%s: kept what is not used", stream)
		}
		if s.SocketSettings.TCPKeepAliveInterval != 15 {
			t.Errorf("%s: an idle connection is forgotten", stream)
		}
	}
}

func TestDocumentTLSIsReadAsALinks(t *testing.T) {
	const pin = `"allowInsecure":true,"pinnedPeerCertSha256":"` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"`
	if documentStreamOf(t, `{"security":"tls","tlsSettings":{`+pin+`}}`).TLSSettings.AllowInsecure {
		t.Error("Xray refuses the option")
	}
	for _, ech := range []string{testECHList, "site.example+https://1.1.1.1/dns-query"} {
		if list := documentStreamOf(t, `{"security":"tls","tlsSettings":{"serverName":"a.example","echConfigList":"`+ech+`"}}`).TLSSettings.ECHConfigList; list != ech {
			t.Errorf("%q became %q", ech, list)
		}
	}
	lookup := `{"security":"tls","tlsSettings":{"serverName":"a.example","echConfigList":"https://1.1.1.1/dns-query"}}`
	rejectDocumentLink(t, storedXray(documentVLESS+`,"streamSettings":`+lookup+"}", documentRelay))
}

const documentHysteria = `{"protocol":"hysteria","settings":{"version":2,"address":"127.0.0.1","port":443},"streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"p"},"finalmask":%s}}`

func TestDocumentHysteriaIsTunedAsALink(t *testing.T) {
	for _, mask := range []string{"null", "{}", `{"quicParams":{"congestion":"brutal","brutalUp":"100 mbps","debug":true,"keepAlivePeriod":1,"maxStreamReceiveWindow":4294967295}}`} {
		res, err := BuildConfigResolvingAtDial(storedXray(fmt.Sprintf(documentHysteria, mask)))
		if err != nil {
			t.Fatal(err)
		}
		quic := res.Config.OutboundConfigs[0].StreamSetting.FinalMask.QuicParams
		if quic.KeepAlivePeriod != 10 || quic.Debug || quic.MaxStreamReceiveWindow > maxQUICWindow {
			t.Errorf("%s: %+v", mask, quic)
		}
		if strings.Contains(mask, "brutal") && (quic.Congestion != "brutal" || quic.BrutalUp == "") {
			t.Error("the server's rates are lost")
		}
	}
	for _, hop := range []string{
		`{"quicParams":{"udpHop":{"ports":"20000-30000","interval":"30"}}}`,
		`{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":"20000-30000"}}]}`,
	} {
		rejectDocument(t, fmt.Sprintf(documentHysteria, hop))
	}
}

// Shadowsocks sends its datagrams beside a stream, under the same masks.
func TestDocumentShadowsocksMasksItsOwnDatagrams(t *testing.T) {
	item := `{"protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":443,"method":"aes-128-gcm","password":"pw"},"streamSettings":{"finalmask":{"udp":[{"type":"salamander","settings":{"password":"abcdef"}}]}}}`
	res, err := BuildConfigResolvingAtDial(storedXray(item))
	if err != nil {
		t.Fatal(err)
	}
	if masks := res.Config.OutboundConfigs[0].StreamSetting.FinalMask.Udp; len(masks) != 1 || masks[0].Type != "salamander" {
		t.Errorf("masks %v", masks)
	}
}

func documentStreamOf(t *testing.T, stream string) *xrayConf.StreamConfig {
	t.Helper()
	res, err := BuildConfigResolvingAtDial(storedXray(documentVLESS + `,"streamSettings":` + stream + "}"))
	if err != nil {
		t.Fatal(err)
	}
	return res.Config.OutboundConfigs[0].StreamSetting
}

func TestDocumentBoundsWhatAStalledReaderHolds(t *testing.T) {
	if window := documentStreamOf(t, `{"network":"grpc","grpcSettings":{"serviceName":"g","initial_windows_size":2147483647}}`).GRPCSettings.InitialWindowsSize; window != 8<<20 {
		t.Errorf("gRPC window %d", window)
	}
	if window := documentStreamOf(t, `{"network":"grpc","grpcSettings":{"initial_windows_size":65536}}`).GRPCSettings.InitialWindowsSize; window != 65536 {
		t.Errorf("a modest gRPC window became %d", window)
	}
	const most = `"uplinkCapacity":4294967295,"downlinkCapacity":4294967295,"cwndMultiplier":4294967295,"maxSendingWindow":4294967295`
	for _, pace := range []string{most, `"mtu":21,"tti":1000,` + most, `"mtu":4294967295,"tti":10,` + most, `"uplinkCapacity":0,"downlinkCapacity":0,"maxSendingWindow":0`} {
		built, err := documentStreamOf(t, `{"network":"kcp","kcpSettings":{`+pace+"}}").KCPSettings.Build()
		if err != nil {
			t.Fatal(err)
		}
		cfg := built.(*kcp.Config)
		for _, packets := range []uint32{cfg.GetSendingInFlightSize(), cfg.GetReceivingInFlightSize(), cfg.GetSendingBufferSize()} {
			if packets == 0 || packets > 4096 {
				t.Errorf("%s: %d packets", pace, packets)
			}
		}
	}
	panel := documentStreamOf(t, `{"network":"kcp","kcpSettings":{"mtu":1350,"tti":50,"uplinkCapacity":12,"downlinkCapacity":100}}`).KCPSettings
	if *panel.UpCap != 12 || *panel.DownCap != 100 || *panel.Mtu != 1350 {
		t.Error("a panel's own mKCP sizes changed")
	}
}

func TestDocumentNamesTheServerToREALITY(t *testing.T) {
	const reality = `"security":"reality","realitySettings":{"publicKey":"Vl19HfL05ZncotJbmutyz3Pq3OnDgD8NFaoeTP4L4NQ"%s}}}`
	server := strings.Replace(documentVLESS, "127.0.0.1", "s.example", 1) + `,"targetStrategy":"ForceIPv6","streamSettings":{`
	for given, want := range map[string]string{"": "s.example", `,"serverName":"site.example"`: "site.example"} {
		res, err := buildConfig([]string{storedXray(server + fmt.Sprintf(reality, given))}, BalancerOptions{}, RoutingProfile{}, "none", func(string) (string, error) { return "203.0.113.7", nil })
		if err != nil {
			t.Fatal(err)
		}
		ob := res.Config.OutboundConfigs[0]
		if name := ob.StreamSetting.REALITYSettings.ServerName; name != want {
			t.Errorf("REALITY names %q", name)
		}
		if ob.TargetStrategy != "" {
			t.Errorf("the document has this device look names up: %s", ob.TargetStrategy)
		}
	}
}

func TestDocumentWireGuardAsksOnlyForWhatItsTunnelCarries(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
	for _, tc := range []struct{ addresses, routes, strategy string }{
		{`["10.66.0.2/32"]`, "", "ForceIPv4"},
		{`["10.66.0.2"]`, `["0.0.0.0/0","::/0"]`, "ForceIPv4"},
		{`["fd00::2/128"]`, "", "ForceIPv6"},
		{`["10.66.0.2/32","fd00::2/128"]`, "", "ForceIPv4v6"},
		{`["10.66.0.2/32","fd00::2/128"]`, `["0.0.0.0/0"]`, "ForceIPv4"},
		{"", "", "ForceIPv4v6"},
		{`["10.66.0.2/32"]`, `["::/0"]`, ""},
	} {
		addresses, routes := "", ""
		if tc.addresses != "" {
			addresses = `"address":` + tc.addresses + ","
		}
		if tc.routes != "" {
			routes = `"allowedIPs":` + tc.routes + ","
		}
		item := `{"protocol":"wireguard","settings":{` + addresses + `"secretKey":"` + key + `","peers":[{` + routes + `"endpoint":"127.0.0.1:51820","publicKey":"` + key + `"}]}}`
		if tc.strategy == "" {
			rejectDocument(t, item)
			continue
		}
		res, err := BuildConfigResolvingAtDial(storedXray(item))
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Config.OutboundConfigs[0].TargetStrategy; got != tc.strategy {
			t.Errorf("addresses %s, routes %s: %s", tc.addresses, tc.routes, got)
		}
	}
}

// The gate names what it leaves out or refuses, and the rest of a document
// reaches Xray. A setting an update of Xray brings has to be judged before it is
// added here: may it open a file, a socket or a listener, ask a resolver, or
// cost without a limit?
func TestDocumentSettingsAreTheOnesJudged(t *testing.T) {
	// Neither transport is supported.
	seen := map[reflect.Type]bool{reflect.TypeFor[xrayConf.MasqueConfig](): true, reflect.TypeFor[xrayConf.XDriveConfig](): true}
	var got []string
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(typ.Elem())
		case reflect.Map:
			walk(typ.Elem())
		case reflect.Struct:
			if seen[typ] || !strings.HasSuffix(typ.PkgPath(), "/infra/conf") {
				return
			}
			seen[typ] = true
			for i := range typ.NumField() {
				if field := typ.Field(i); field.IsExported() {
					name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
					got = append(got, typ.Name()+"."+cmp.Or(name, field.Name))
					walk(field.Type)
				}
			}
		}
	}
	for _, settings := range []any{
		xrayConf.StreamConfig{}, xrayConf.AuthenticatorRequest{},
		xrayConf.VLessOutboundConfig{}, xrayConf.VMessOutboundConfig{}, xrayConf.TrojanClientConfig{},
		xrayConf.ShadowsocksClientConfig{}, xrayConf.SocksClientConfig{}, xrayConf.HTTPClientConfig{},
		xrayConf.HysteriaClientConfig{}, xrayConf.WireGuardConfig{},
	} {
		walk(reflect.TypeOf(settings))
	}
	for _, table := range []map[string]func() maskSettings{tcpMasks, udpMasks} {
		for _, create := range table {
			walk(reflect.TypeOf(create()))
		}
	}
	slices.Sort(got)
	raw, err := os.ReadFile("testdata/document_settings.txt")
	if err != nil {
		t.Fatal(err)
	}
	judged := strings.Fields(string(raw))
	for _, name := range got {
		if !slices.Contains(judged, name) {
			t.Errorf("not judged: %s", name)
		}
	}
	for _, name := range judged {
		if !slices.Contains(got, name) {
			t.Errorf("Xray no longer has %s", name)
		}
	}
}

// A name looked up before the dial is still what the server is asked for.
func TestDocumentKeepsTheNameOfAnAddressLookedUp(t *testing.T) {
	webSocket := func(s *xrayConf.StreamConfig) string { return s.WSSettings.Host }
	for _, tc := range []struct {
		stream, want string
		asked        func(*xrayConf.StreamConfig) string
	}{
		{`"network":"ws"`, "edge.test", webSocket},
		{`"network":"ws","wsSettings":{"headers":{"HOST":"front.test"}}`, "front.test", webSocket},
		{`"network":"ws","wsSettings":{"host":"front.test"}`, "front.test", webSocket},
		{`"network":"xhttp"`, "edge.test", func(s *xrayConf.StreamConfig) string { return s.XHTTPSettings.Host }},
		{`"network":"httpupgrade"`, "edge.test", func(s *xrayConf.StreamConfig) string { return s.HTTPUPGRADESettings.Host }},
		{`"network":"xhttp","xhttpSettings":{"path":"/x"}`, "edge.test", func(s *xrayConf.StreamConfig) string { return s.XHTTPSettings.Host }},
		{`"network":"httpupgrade","httpupgradeSettings":{"path":"/x"}`, "edge.test", func(s *xrayConf.StreamConfig) string { return s.HTTPUPGRADESettings.Host }},
		{`"network":"raw","security":"tls"`, "edge.test", func(s *xrayConf.StreamConfig) string { return s.TLSSettings.ServerName }},
		{`"network":"raw","security":"reality","realitySettings":{"publicKey":"` + strings.Repeat("A", 43) + `","fingerprint":"chrome"}`, "edge.test",
			func(s *xrayConf.StreamConfig) string { return s.REALITYSettings.ServerName }},
	} {
		link := storedXray(strings.Replace(documentVLESS, "127.0.0.1", "edge.test", 1) + `,"streamSettings":{` + tc.stream + `}}`)
		res, err := buildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none", func(string) (string, error) { return "127.0.0.9", nil })
		if err != nil {
			t.Errorf("%s: %v", tc.stream, err)
			continue
		}
		ob := res.Config.OutboundConfigs[0]
		if got := tc.asked(ob.StreamSetting); got != tc.want || !strings.Contains(string(*ob.Settings), "127.0.0.9") {
			t.Errorf("%s: asks for %q at %s, want %q", tc.stream, got, *ob.Settings, tc.want)
		}
	}
}

func TestProvesItself(t *testing.T) {
	const vless = "vless://" + testVMessUUID + "@192.168.1.7:443?type=tcp"
	const trojan = `{"protocol":"trojan","settings":{"servers":[{"address":"server.test","port":443,"password":"pw"}]},"streamSettings":{"network":"tcp"`
	for link, want := range map[string]bool{
		vless:                      false,
		vless + "&security=none":   false,
		vless + "&encryption=none": false,
		vless + "&security=tls":    true,
		vless + "&encryption=mlkem768x25519plus.native.0rtt." + strings.Repeat("A", 43): true,
		"trojan://pw@server.test:443":                                          true,
		"ss://chacha20-ietf-poly1305:pw@server.test:8388":                      true,
		"hysteria2://pw@server.test:443":                                       true,
		"socks5://user:pw@server.test:1080":                                    false,
		"https://user:pw@server.test:443":                                      false,
		storedXray(trojan + `}}`):                                              false,
		storedXray(trojan + `,"security":"tls"}}`):                             true,
		storedXray(trojan+`,"security":"tls"}}`, trojan+`,"security":"tls"}}`): false, // through a relay
	} {
		res, err := BuildConfigPreResolvedBy([]string{link}, BalancerOptions{}, RoutingProfile{}, "none",
			func(context.Context, string) ([]net.IP, error) { return nil, errors.New("left to the dial") })
		if err != nil {
			t.Errorf("%s: %v", link, err)
		} else if got := ProvesItself(&res.Config.OutboundConfigs[0]); got != want {
			t.Errorf("ProvesItself(%s) = %v", link, got)
		}
	}
}

func TestTransportSecurity_AnXHTTPDownloadIsJudgedByItsOwn(t *testing.T) {
	resolveAs(t, map[string]string{"cdn.example.org": "1.2.3.4", "lan.example.org": "192.168.1.10"})
	for _, test := range []struct {
		main, download, address string
		refused                 bool
	}{
		{"tls", "none", "cdn.example.org", true},
		{"tls", "none", "1.2.3.4", true},
		{"tls", "none", "lan.example.org", false},
		{"tls", "none", "nas.lan", false},
		{"none", "none", "cdn.example.org", true},
		{"none", "tls", "cdn.example.org", false},
	} {
		stream := `{"network":"xhttp","security":"` + test.main + `","xhttpSettings":{"extra":{"downloadSettings":{"network":"xhttp","address":"` + test.address + `","port":443,"security":"` + test.download + `"}}}}`
		link := "vless://" + testVMessUUID + "@192.168.1.10:443?type=xhttp&security=" + test.main + "&extra=" +
			url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"`+test.address+`","port":443,"security":"`+test.download+`"}}`)
		for _, server := range []string{link, storedXray(documentVLESS + `,"streamSettings":` + stream + `}`)} {
			_, err := BuildConfig([]string{server}, BalancerOptions{}, RoutingProfile{}, "none")
			if refused := err != nil && strings.Contains(err.Error(), "no TLS, REALITY or VLESS encryption"); refused != test.refused || err != nil && !refused {
				t.Errorf("%+v: %v", test, err)
			}
		}
	}
}
