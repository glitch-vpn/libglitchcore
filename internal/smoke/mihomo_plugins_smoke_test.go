//go:build integration && !no_mihomo && !no_xray

package smoke

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestSmoke_MihomoPlugins(t *testing.T) {
	echo := echoBody(t, "through mihomo")
	check := func(t *testing.T, port int, plugin string, want bool) {
		t.Helper()
		link := fmt.Sprintf("ss://chacha20-ietf-poly1305:pw@127.0.0.1:%d/?plugin=%s", port, url.QueryEscape(plugin))
		checkMihomoEcho(t, link, echo.Listener.Addr().String(), want)
	}
	const ss = `{"method":"chacha20-ietf-poly1305","password":"pw","network":"tcp"}`
	t.Run("obfs-local", func(t *testing.T) {
		port := startXrayManagedInbound(t, "shadowsocks", ss, `{"network":"raw","rawSettings":{"header":{"type":"http","request":{"path":["/"]}}}}`)
		check(t, port, "obfs-local;obfs=http;obfs-host=edge.test;obfs-uri=/", true)
		check(t, port, "", false)
		link := fmt.Sprintf("ss://chacha20-ietf-poly1305:pw@127.0.0.1:%d/?plugin=obfs-local%%3Bobfs%%3Dhttp", port)
		got := pinger.Measure(pinger.Request{Links: []string{link}, ProbeURL: echo.URL, TimeoutMs: 5000})
		if len(got) != 1 || !got[0].Alive || got[0].Engine != "mihomo" {
			t.Error("automatic ping did not use mihomo")
		}
	})
	for _, plugin := range []string{"v2ray-plugin", "gost"} {
		t.Run(plugin, func(t *testing.T) {
			cert, key, _ := managedSelfSignedCert(t, "edge.test")
			stream := fmt.Sprintf(`{"network":"ws","wsSettings":{"host":"edge.test","path":"/front"},"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)
			port := startXrayManagedInbound(t, "shadowsocks", ss, stream)
			opts := plugin + ";mode=websocket;host=edge.test;path=/front;tls;skip-cert-verify=true;mux=0"
			data := `{"mode":"websocket","host":"edge.test","path":"/front","tls":true,"skip-cert-verify":true,"mux":0}`
			if plugin == "gost" {
				data = `{"route":"wss","host":"edge.test","path":"/front","skip-cert-verify":true,"mux":false}`
			} else {
				opts += ";fast-open"
			}
			authority := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("chacha20-ietf-poly1305:pw@127.0.0.1:%d", port)))
			checkMihomoEcho(t, "ss://"+authority+"?"+plugin+"="+base64.StdEncoding.EncodeToString([]byte(data)), echo.Listener.Addr().String(), true)
			check(t, port, opts, true)
			check(t, port, "", false)
			check(t, port, strings.Replace(opts, "/front", "/wrong", 1), false)
			check(t, port, strings.Replace(opts, "mux=0", "mux=1", 1), false)
		})
	}
	t.Run("shadow-tls", func(t *testing.T) {
		decoy := httptest.NewTLSServer(http.NotFoundHandler())
		defer decoy.Close()
		port := freePort(t)
		in, err := inbound.NewShadowSocks(&inbound.ShadowSocksOption{BaseOption: inboundOn("ss", port), Cipher: "chacha20-ietf-poly1305", Password: "pw",
			ShadowTLS: inbound.ShadowTLS{Enable: true, Version: 3, StrictMode: true, Users: []inbound.ShadowTLSUser{{Name: "u", Password: "shadow"}}, Handshake: inbound.ShadowTLSHandshakeOptions{Dest: decoy.Listener.Addr().String()}}})
		if err != nil {
			t.Fatal(err)
		}
		listenInbound(t, in)
		check(t, port, "shadow-tls;host=localhost;password=shadow;version=3;skip-cert-verify=true", true)
		legacy := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("chacha20-ietf-poly1305:pw@127.0.0.1:%d", port)))
		opts := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"version":"3","host":"localhost","password":"shadow","skip-cert-verify":true,"address":"127.0.0.1","port":"%d"}`, port)))
		checkMihomoEcho(t, "ss://"+legacy+"?shadow-tls="+opts, echo.Listener.Addr().String(), true)
		check(t, port, "", false)
	})
}
