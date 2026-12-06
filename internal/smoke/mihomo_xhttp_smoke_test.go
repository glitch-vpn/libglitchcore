//go:build integration && !no_mihomo && !no_xray

package smoke

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

func TestSmoke_Mihomo_XHTTP(t *testing.T) {
	t.Run("extra reaches separate upload and download listeners", func(t *testing.T) {
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		const stream = `{"network":"xhttp","xhttpSettings":{"path":"/xhttp","mode":"packet-up"}}`
		backend := startXrayManagedInbound(t, "vless", settings, stream)

		uplink, uploads := xhttpFront(t, backend, "/up/", "POST", "upload")
		downlink, downloads := xhttpFront(t, backend, "/down/", "GET", "download")
		extra := fmt.Sprintf(`{"headers":{"X-Smoke":"upload"},"xPaddingBytes":"100-1000","downloadSettings":{
			"address":"127.0.0.1","port":%d,"network":"xhttp",
			"xhttpSettings":{"path":"/down","headers":{"X-Smoke":"download"}}
		}}`, downlink)
		link := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=splithttp&path=/up&mode=packet-up&extra=%s",
			testUUID, uplink, url.QueryEscape(extra))

		core.Initialize()
		ev := captureEvents(t)
		echo := echoBody(t, "198.51.100.55")
		startEngineInProxyMode(t, "mihomo", link, map[string]string{
			"probeUrl": echo.URL, "ipv4EchoUrl": echo.URL, "disableIPv6": "1",
		}, nil)
		ev.waitFor(t, core.EngineConnected, 30*time.Second)
		var ip struct {
			IPv4      string `json:"ipv4"`
			IPv4Error string `json:"ipv4Error"`
		}
		if err := json.Unmarshal([]byte(ev.waitFor(t, core.IPEvent, 30*time.Second)), &ip); err != nil {
			t.Fatalf("IPEvent JSON: %v", err)
		}
		if ip.IPv4 != "198.51.100.55" || uploads.Load() == 0 || downloads.Load() == 0 {
			t.Fatalf("xhttp split: ipv4=%q (%q), uploads=%d, downloads=%d",
				ip.IPv4, ip.IPv4Error, uploads.Load(), downloads.Load())
		}
	})
}

func xhttpFront(t *testing.T, backend int, prefix, method, header string) (int, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	upstream := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", backend)}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ref, err := url.Parse(r.Referer())
		suffix, found := strings.CutPrefix(r.URL.Path, prefix)
		if err != nil || !found || suffix == "" ||
			r.Method != method || r.Header.Get("X-Smoke") != header {
			http.Error(w, "unexpected xhttp request", http.StatusBadRequest)
			return
		}
		if padding := len(ref.Query().Get("x_padding")); padding < 100 || padding > 1000 {
			http.Error(w, "unexpected xhttp padding", http.StatusBadRequest)
			return
		}
		requests.Add(1)
		r.URL.Path = "/xhttp/" + suffix
		proxy.ServeHTTP(w, r)
	}))
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	front.Config.Protocols = protocols
	front.Start()
	t.Cleanup(front.Close)
	return front.Listener.Addr().(*net.TCPAddr).Port, &requests
}
