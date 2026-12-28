//go:build !no_xray

package pinger

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	xrayCore "github.com/xtls/xray-core/core"
)

func TestXrayDocumentPeers(t *testing.T) {
	xraydialer.InstallManagedDialer()
	const user = `"id":"b0316ca9-29aa-45b0-ace3-889bac7e7e94"`
	const ws = `{"network":"ws","wsSettings":{"path":"/only-here"}}`
	const kcp = `{"network":"kcp","finalmask":{"udp":[{"type":"mkcp-legacy","settings":{"value":"sample"}},{"type":"mkcp-legacy","settings":{"header":"wechat"}}]}}`
	const ss = `"method":"aes-128-gcm","password":"test"`
	const account = `"user":"guest","pass":"test"`
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "through") }))
	defer echo.Close()
	for _, tc := range []struct{ protocol, server, client, stream string }{
		{"vless", `{"clients":[{` + user + `}],"decryption":"none"}`, `{"vnext":[{%s,"users":[{` + user + `,"encryption":"none"}]}]}`, ws},
		{"vmess", `{"clients":[{` + user + `}]}`, `{"vnext":[{%s,"users":[{` + user + `,"security":"auto"}]}]}`, "{}"},
		{"vmess", `{"clients":[{` + user + `}]}`, `{%s,` + user + `,"security":"auto"}`, kcp},
		{"trojan", `{"clients":[{"password":"test"}]}`, `{"servers":[{%s,"password":"test"}]}`, "{}"},
		{"shadowsocks", "{" + ss + "}", `{%s,` + ss + `}`, "{}"},
		{"socks", `{"auth":"password","accounts":[{` + account + `}]}`, `{"servers":[{%s,"users":[{` + account + `}]}]}`, "{}"},
		{"http", `{"accounts":[{` + account + `}]}`, `{%s,` + account + `}`, "{}"},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			var peer *xrayCore.Instance
			port, err := loopbackport.Retry(func(port int) error {
				cfg := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":%q,"settings":%s,"streamSettings":%s}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, port, tc.protocol, tc.server, tc.stream)
				var startErr error
				peer, startErr = xrayCore.StartInstance("json", []byte(cfg))
				return startErr
			})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			settings := fmt.Sprintf(tc.client, fmt.Sprintf(`"address":"127.0.0.1","port":%d`, port))
			payload := fmt.Sprintf(`[{"protocol":%q,"settings":%s,"streamSettings":%s}]`, tc.protocol, settings, tc.stream)
			if tc.stream == kcp {
				payload = strings.Replace(payload, kcp, `{"network":"kcp","kcpSettings":{"seed":"sample","header":{"type":"wechat-video"}}}`, 1)
			}
			request := func(payload string) bool {
				link, err := documentlink.Encode(documentlink.Xray, "peer", []byte(payload))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := xrayconfig.CheckLink(link, ""); err != nil {
					t.Fatal(err)
				}
				d, err := NewDialer(context.Background(), "xray", link, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Release()
				client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: d.Dial, DisableKeepAlives: true}}
				resp, err := client.Get(echo.URL)
				if err != nil {
					return false
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				return err == nil && string(body) == "through"
			}
			if !request(payload) {
				t.Fatal("carried document failed to reach peer")
			}
			if tc.stream == ws && request(strings.Replace(payload, "/only-here", "/wrong", 1)) {
				t.Fatal("wrong WebSocket path worked")
			}
			if tc.stream == kcp && request(strings.Replace(payload, "sample", "wrong", 1)) {
				t.Fatal("wrong mKCP seed worked")
			}
			if tc.protocol == "shadowsocks" || tc.protocol == "http" {
				if !request(payload[:len(payload)-1] + "," + payload[1:]) {
					t.Fatal("chain did not reach the exit")
				}
				closed, err := loopbackport.Pick()
				if err != nil {
					t.Fatal(err)
				}
				relay := strings.Replace(payload, fmt.Sprintf(`"port":%d`, port), fmt.Sprintf(`"port":%d`, closed), 1)
				if request(payload[:len(payload)-1] + "," + relay[1:]) {
					t.Fatal("reached exit with relay down")
				}
			}
		})
	}
}

// A relay that never answers holds its hop in Xray's retries, not the ping.
func TestXrayDocumentReleaseDoesNotWaitForASilentRelay(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	const user = `"id":"b0316ca9-29aa-45b0-ace3-889bac7e7e94","encryption":"none"`
	link, err := documentlink.Encode(documentlink.Xray, "", fmt.Appendf(nil,
		`[{"protocol":"vless","settings":{"address":"127.0.0.1","port":1,%s}},{"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,%s},"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"g"}}}]`,
		user, silent.Addr().(*net.TCPAddr).Port, user))
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDialer(context.Background(), "xray", link, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := http.Client{Timeout: 300 * time.Millisecond, Transport: &http.Transport{DialContext: d.Dial, DisableKeepAlives: true}}
	if resp, err := client.Get("http://127.0.0.1:1/"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("answered through a silent relay")
	}
	started := time.Now()
	d.Release()
	if took := time.Since(started); took > time.Second {
		t.Fatalf("the release took %v", took)
	}
}
