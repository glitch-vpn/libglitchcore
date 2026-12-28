//go:build integration && !no_mihomo && !no_xray

package smoke

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestSmoke_MihomoVLESSHTTP(t *testing.T) {
	echo := echoBody(t, "through mihomo")
	check := func(t *testing.T, port int, query string, want bool) {
		t.Helper()
		link := fmt.Sprintf("vless://%s@127.0.0.1:%d?%s", testUUID, port, query)
		checkMihomoEcho(t, link, echo.Listener.Addr().String(), want)
	}

	t.Run("inactive settings", func(t *testing.T) {
		port := startVlessServer(t)
		check(t, port, "type=tcp&pqv=AAAA&fragment=10-20,1,tlshello", true)
		check(t, port, "type=tcp&fm="+url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"fixture"}}]}`), true)
	})

	t.Run("TCP header", func(t *testing.T) {
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		port := startXrayManagedInbound(t, "vless", settings, `{"network":"raw","rawSettings":{"header":{"type":"http","request":{"path":["/stream"]}}}}`)
		const base = "type=raw&host=edge.example&path=/stream"
		check(t, port, base+"&headerType=http", true)
		check(t, port, "type=http&host=edge.example&path=/stream", true)
		check(t, port, base, false)
	})

	t.Run("HTTP default path", func(t *testing.T) {
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		port := startXrayManagedInbound(t, "vless", settings, `{"network":"raw","rawSettings":{"header":{"type":"http","request":{"path":["/"]}}}}`)
		check(t, port, "type=http", true)
	})

	t.Run("Clash HTTP over TLS", func(t *testing.T) {
		cert, key, _ := managedSelfSignedCert(t, "edge.test")
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		stream := fmt.Sprintf(`{"network":"raw","rawSettings":{"header":{"type":"http","request":{"path":["/"]}}},
			"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)
		port := startXrayManagedInbound(t, "vless", settings, stream)
		const base = "encryption=none&security=tls&type=http&sni=edge.test&allowInsecure=1"
		check(t, port, base, true)
		check(t, port, base+"&mode=multi", false)
	})

	t.Run("HTTP/2", func(t *testing.T) {
		addr := fmt.Sprintf("127.0.0.1:%d", startVlessServer(t))
		front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 || r.Host != "edge.example" || r.URL.Path != "/stream?v=1" {
				http.NotFound(w, r)
				return
			}
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			// The client waits for response headers before sending the VLESS request.
			w.(http.Flusher).Flush()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = io.Copy(conn, r.Body)
			}()
			_, _ = io.Copy(w, conn)
			_ = r.Body.Close()
			<-done
		}))
		front.EnableHTTP2 = true
		front.StartTLS()
		defer front.Close()
		port := front.Listener.Addr().(*net.TCPAddr).Port
		const base = "security=tls&allowInsecure=1&encryption=none&type="
		for _, network := range []string{"h2", "http"} {
			check(t, port, base+network+"&host=edge.example&path=%2Fstream%3Fv%3D1", true)
		}
		check(t, port, base+"h2&host=edge.example&path=/stream", false)
		check(t, port, base+"h2&path=%2Fstream%3Fv%3D1", false)
	})
}

func TestSmoke_MihomoHysteria2RepeatedMask(t *testing.T) {
	cert, key, pin := managedSelfSignedCert(t, "edge.test")
	const mask = `{"udp":[{"type":"salamander","settings":{"password":"fixture"}}]}`
	stream := fmt.Sprintf(`{"network":"hysteria","hysteriaSettings":{"version":2,"auth":"pw"},"finalmask":%s,
		"security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":[%q],"key":[%q]}]}}`, mask, cert, key)
	port := startXrayManagedInbound(t, "hysteria", `{"version":2,"clients":[{"auth":"pw","email":"a"}]}`, stream)
	base := fmt.Sprintf("hy2://pw@127.0.0.1:%d/?sni=edge.test&pinSHA256=%s", port, pin)
	echo := echoBody(t, "through mihomo")
	checkMihomoEcho(t, base+"&obfs=salamander&obfs-password=fixture&fm="+url.QueryEscape(mask), echo.Listener.Addr().String(), true)
	checkMihomoEcho(t, base, echo.Listener.Addr().String(), false)
}

func checkMihomoEcho(t *testing.T, link, addr string, want bool) {
	t.Helper()
	d, err := pinger.NewDialer(context.Background(), "mihomo", link, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Release()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	conn, err := d.Dial(ctx, "tcp", addr)
	if err != nil {
		if want {
			t.Error(err)
		}
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	var res *http.Response
	if _, err = io.WriteString(conn, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"); err == nil {
		res, err = http.ReadResponse(bufio.NewReader(conn), nil)
	}
	if err != nil {
		if want {
			t.Error(err)
		}
		return
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1024))
	if !want || err != nil || string(body) != "through mihomo" {
		t.Errorf("unexpected response, want success = %t", want)
	}
}
