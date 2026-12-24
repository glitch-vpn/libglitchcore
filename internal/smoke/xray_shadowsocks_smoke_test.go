//go:build integration && !no_xray

package smoke

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	xrayCore "github.com/xtls/xray-core/core"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

// requireAnswers pings every link at once and compares which ones answered.
func requireAnswers(t *testing.T, target string, links map[string]bool) {
	t.Helper()
	req := pinger.Request{Engine: "xray", ProbeURL: target, TimeoutMs: 5000}
	for link := range links {
		req.Links = append(req.Links, link)
	}
	for i, result := range pinger.Measure(req) {
		if link := req.Links[i]; result.Alive != links[link] {
			t.Errorf("%s answers: %t (%s)", link, result.Alive, result.Error)
		}
	}
}

func TestSmoke_XrayShadowsocksStreams(t *testing.T) {
	core.Initialize()
	target := echoBody(t, "ok")
	cert, key, pin := managedSelfSignedCert(t, "entry.test")
	const key2022 = "MDEyMzQ1Njc4OWFiY2RlZg=="
	settings := func(method, password string) string {
		return fmt.Sprintf(`{"method":%q,"password":%q,"network":"tcp,udp"}`, method, password)
	}
	login := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:fixture"))
	overWS := startXrayManagedInbound(t, "shadowsocks", settings("aes-256-gcm", "fixture"),
		fmt.Sprintf(`{"network":"ws","wsSettings":{"path":"/s"},"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key))
	const salamanderUDP = `{"type":"salamander","settings":{"password":"fixture-salamander"}}`
	mask := strings.TrimSuffix(headerMask, "}") + `,"udp":[` + salamanderUDP + `]}`
	masked := startXrayManagedInbound(t, "shadowsocks", settings("2022-blake3-aes-128-gcm", key2022), `{"network":"tcp","finalmask":`+mask+`}`)

	ws := fmt.Sprintf("ss://%s@127.0.0.1:%d", login, overWS)
	wsOld := "ss://" + base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "aes-256-gcm:fixture@127.0.0.1:%d", overWS))
	query := "?type=ws&path=%2Fs&host=entry.test&security=tls&sni=entry.test&pcs=" + pin
	custom := fmt.Sprintf("ss://2022-blake3-aes-128-gcm:%s@127.0.0.1:%d?type=tcp", url.QueryEscape(key2022), masked)
	requireAnswers(t, target.URL, map[string]bool{
		ws + query:                              true,
		wsOld + query:                           true,
		ws:                                      false,
		custom + "&fm=" + url.QueryEscape(mask): true,
		custom:                                  false,
	})

	echo := udpEchoServer(t)
	for query, want := range map[string]bool{"&fm=" + url.QueryEscape(mask): true, "&fm=" + url.QueryEscape(headerMask): false} {
		ev := captureEvents(t)
		port := startEngineInProxyMode(t, "xray", custom+query, map[string]string{
			"disableIPv6": "1", "probeUrl": target.URL, "resolveExternalIp": "0",
		}, nil)
		ev.waitFor(t, core.EngineConnected, 30*time.Second)
		if relayed := socksUDPRelays(t, port, "", "", echo); relayed != want {
			t.Errorf("a datagram came back: %t, want %t", relayed, want)
		}
		stopEngine(t, "xray")
	}
}

// Behind a web server only the stream reaches Shadowsocks: its UDP port is
// closed, and a name the app asks for has to travel in the stream.
func TestSmoke_XrayShadowsocksResolvesOverItsStream(t *testing.T) {
	core.Initialize()
	target := echoBody(t, "ok")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	resolver := &dns.Server{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		asked.Add(1)
		reply := new(dns.Msg).SetReply(query)
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 7)}}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = resolver.ActivateAndServe() }()
	t.Cleanup(func() { _ = resolver.Shutdown() })
	serverPort := freePort(t)
	server, err := xrayCore.StartInstance("json", fmt.Appendf(nil, `{"log":{"logLevel":"none"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"method":"aes-256-gcm","password":"fixture","network":"tcp"},
			"streamSettings":{"network":"ws","wsSettings":{"path":"/s"}}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}},
			{"tag":"resolver","protocol":"freedom","settings":{"redirect":%q,"firewall":[{"action":"allow"}]}}],
		"routing":{"rules":[{"type":"field","port":53,"outboundTag":"resolver"}]}}`, serverPort, listener.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	ev := captureEvents(t)
	port := startEngineInProxyMode(t, "xray", fmt.Sprintf("ss://aes-256-gcm:fixture@127.0.0.1:%d?type=ws&path=%%2Fs", serverPort), map[string]string{
		"disableIPv6": "1", "probeUrl": target.URL, "resolveExternalIp": "0",
	}, &dnsconfig.Config{Mode: dnsconfig.ModeNormal, Servers: []string{"192.0.2.53"}})
	ev.waitFor(t, core.EngineConnected, 30*time.Second)
	query, err := new(dns.Msg).SetQuestion("udp-probe.test.", dns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	answered := socksUDPEchoes(t, port, "", "", socksUDPDatagram(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 53}, query))
	if !answered || asked.Load() == 0 {
		t.Errorf("answered: %t, the resolver was asked %d times", answered, asked.Load())
	}
	stopEngine(t, "xray")
}
