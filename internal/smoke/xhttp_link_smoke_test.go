//go:build integration && !no_xray

package smoke

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestSmoke_XHTTPLinkSettings(t *testing.T) {
	t.Run("VMess JSON padding", func(t *testing.T) {
		settings := fmt.Sprintf(`{"clients":[{"id":%q}]}`, testUUID)
		const stream = `{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"packet-up","xPaddingBytes":"37"}}`
		backend := startXrayManagedInbound(t, "vmess", settings, stream)
		port, rejected := xhttpLinkFront(t, backend, func(r *http.Request) bool {
			ref, err := url.Parse(r.Referer())
			return err == nil && len(ref.Query().Get("x_padding")) == 37
		})
		link := func(options string) string {
			payload := fmt.Sprintf(`{"add":"127.0.0.1","port":%d,"id":%q,"net":"xhttp","type":"packet-up","path":"/x"%s}`,
				port, testUUID, options)
			return "vmess://" + base64.StdEncoding.EncodeToString([]byte(payload))
		}
		t.Run("flat", func(t *testing.T) {
			probeXHTTPLink(t, "xray", link(`, "x_padding_bytes":"37"`), true)
		})
		t.Run("nested", func(t *testing.T) {
			probeXHTTPLink(t, "xray", link(`, "extra":{"xPaddingBytes":"37"}`), true)
		})
		t.Run("flat beside an empty extra", func(t *testing.T) {
			probeXHTTPLink(t, "xray", link(`, "xPaddingBytes":37, "extra":{}`), true)
		})
		t.Run("without padding", func(t *testing.T) {
			before := rejected.Load()
			probeXHTTPLink(t, "xray", link(""), false)
			if rejected.Load() == before {
				t.Fatal("the peer did not reject a request without the required padding")
			}
		})
	})

	t.Run("VMess JSON as panels write it", func(t *testing.T) {
		settings := fmt.Sprintf(`{"clients":[{"id":%q}]}`, testUUID)
		cert, key, pin := managedSelfSignedCert(t, "vm.test")
		tls := fmt.Sprintf(`"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}`, cert, key)
		link := func(port int, options string) string {
			payload := fmt.Sprintf(`{"add":"127.0.0.1","port":%d,"id":%q,"path":"/x",%s}`, port, testUUID, options)
			return "vmess://" + base64.StdEncoding.EncodeToString([]byte(payload))
		}
		xhttp := startXrayManagedInbound(t, "vmess", settings, `{"network":"xhttp","xhttpSettings":{"path":"/x"}}`)
		xhttpTLS := startXrayManagedInbound(t, "vmess", settings, `{"network":"xhttp","xhttpSettings":{"path":"/x"},`+tls+`}`)
		wsTLS := startXrayManagedInbound(t, "vmess", settings, `{"network":"ws","wsSettings":{"path":"/x"},`+tls+`}`)
		for _, tc := range []struct {
			name, engine string
			port         int
			options      string
			alive        bool
		}{
			{"Xboard", "xray", xhttp, `"net":"xhttp","type":"xhttp","mode":"auto","extra":null`, true},
			{"HiddifyPanel", "xray", xhttp, `"net":"xhttp","type":"none","extra":"{\"headers\":{}}"`, true},
			{"XHTTP skip with a pin", "xray", xhttpTLS, `"net":"xhttp","tls":"tls","allowInsecure":1,"pcs":"` + pin + `"`, true},
			{"XHTTP skip of a bad certificate", "xray", xhttpTLS, `"net":"xhttp","tls":"tls","allowInsecure":1`, false},
			{"WebSocket skip with a pin", "xray", wsTLS, `"net":"ws","tls":"tls","allowInsecure":1,"ech":false,"pcs":"` + pin + `"`, true},
			{"WebSocket skip", "mihomo", wsTLS, `"net":"ws","tls":"tls","allow_insecure":true,"ech":false`, true},
			{"WebSocket without the skip", "mihomo", wsTLS, `"net":"ws","tls":"tls"`, false},
			{"WebSocket and an ECH lookup", "mihomo", wsTLS, `"net":"ws","tls":"tls","ech":"https://1.1.1.1/dns-query","pcs":"` + pin + `"`, false},
		} {
			if slices.Contains(smokeEngines, tc.engine) {
				t.Run(tc.name+" on "+tc.engine, func(t *testing.T) {
					probeXHTTPLink(t, tc.engine, link(tc.port, tc.options), tc.alive)
				})
			}
		}
	})

	t.Run("VLESS settings a server does without", func(t *testing.T) {
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		port := startXrayManagedInbound(t, "vless", settings, `{"network":"xhttp","xhttpSettings":{"path":"/x"}}`)
		download := fmt.Sprintf(`{"downloadSettings":{"address":"127.0.0.1","port":%d,"network":"xhttp",`+
			`"xhttpSettings":{"path":"/x","sessionPlacement":"path","extra":{"headers":{"X-Test":"a"}}}}}`, port)
		for _, options := range []string{"&sit=64&sil=12", "&sit=36", "&sit=0&sil=0", "&sil=12", "&extra=" + url.QueryEscape(download)} {
			for _, engine := range smokeEngines {
				t.Run(fmt.Sprintf("%.12s on %s", options, engine), func(t *testing.T) {
					probeXHTTPLink(t, engine, fmt.Sprintf("vless://%s@127.0.0.1:%d?type=xhttp&path=/x&mode=packet-up%s", testUUID, port, options), true)
				})
			}
		}
	})

	t.Run("VLESS legacy session settings", func(t *testing.T) {
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		const stream = `{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"packet-up","sessionIDPlacement":"query","sessionIDKey":"sid"}}`
		backend := startXrayManagedInbound(t, "vless", settings, stream)
		port, rejected := xhttpLinkFront(t, backend, func(r *http.Request) bool {
			id := r.URL.Query().Get("sid")
			return len(id) == 12 && !strings.ContainsFunc(id, func(r rune) bool { return r < '0' || r > '9' })
		})
		base := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=xhttp&path=/x&mode=packet-up", testUUID, port)
		oldNames := "&extra=" + url.QueryEscape(`{"sessionPlacement":"query","sessionKey":"sid"}`)
		sizing := "&sit=number&sil=12"
		for _, engine := range []string{"xray", "mihomo"} {
			if !slices.Contains(smokeEngines, engine) {
				continue
			}
			t.Run(engine, func(t *testing.T) {
				probeXHTTPLink(t, engine, base+oldNames+sizing, true)
				for _, control := range []string{base + oldNames, base + sizing} {
					before := rejected.Load()
					probeXHTTPLink(t, engine, control, false)
					if rejected.Load() == before {
						t.Fatal("the peer did not reject a request missing the required session settings")
					}
				}
			})
		}
	})
}

func xhttpLinkFront(t *testing.T, backend int, accepts func(*http.Request) bool) (int, *atomic.Int64) {
	t.Helper()
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", backend)})
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	proxy.Transport = transport
	var rejected atomic.Int64
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !accepts(r) {
			rejected.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	front.Config.Protocols = new(http.Protocols)
	front.Config.Protocols.SetHTTP1(true)
	front.Config.Protocols.SetUnencryptedHTTP2(true)
	front.Start()
	t.Cleanup(front.Close)
	return front.Listener.Addr().(*net.TCPAddr).Port, &rejected
}

func probeXHTTPLink(t *testing.T, engine, link string, wantAlive bool) {
	t.Helper()
	echo := echoBody(t, "xhttp")
	results := pinger.Measure(pinger.Request{
		Engine: engine, Links: []string{link}, ProbeURL: echo.URL, TimeoutMs: 1800, Concurrency: 1,
	})
	if len(results) != 1 || results[0].Alive != wantAlive {
		t.Fatalf("%s XHTTP probe alive did not match %t: %+v", engine, wantAlive, results)
	}
}
