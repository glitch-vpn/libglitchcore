//go:build integration && !no_mihomo && !no_xray

package smoke

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

// Links as panels and clients write them, each from the source it names, reach a
// server of the kind they are for. The range names one live port. A port listed
// alongside the range is also a candidate for the first datagram.
func TestSmoke_LinksAsWritten(t *testing.T) {
	data, err := os.ReadFile("../linkcheck/testdata/written.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		From, Server, Link string
		FM                 json.RawMessage
		Mihomo, Xray       *bool
		Hops               bool
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 71 {
		t.Errorf("%d links are left of 71", len(rows))
	}
	cert, key, pin := managedSelfSignedCert(t, "server.example")
	if err := ca.AddCertificate(cert); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.ResetCertificate)
	raw, _ := hex.DecodeString(pin)
	pins := strings.NewReplacer(
		"PIN:COLONS", strings.ToUpper(regexp.MustCompile("..").ReplaceAllString(pin, "$0:")[:95]),
		"PIN-DASHES", regexp.MustCompile("..").ReplaceAllString(pin, "$0-")[:95],
		"PIN64", url.QueryEscape(base64.StdEncoding.EncodeToString(raw)),
		"PIN", pin)

	tls := fmt.Sprintf(`"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]`, cert, key)
	hysteria := `{"network":"hysteria","hysteriaSettings":{"version":2,"auth":"pw"},` + tls + `,"alpn":["h3"]}`
	masked := hysteria + `,"finalmask":{"udp":[{"type":"salamander","settings":{"password":"fixture"%s}}]}}`
	const hysteriaUsers = `{"version":2,"clients":[{"auth":"pw","email":"a"}]}`
	vlessUsers := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
	ports := map[string]int{
		"hy2":        startXrayManagedInbound(t, "hysteria", hysteriaUsers, hysteria+"}"),
		"salamander": startXrayManagedInbound(t, "hysteria", hysteriaUsers, fmt.Sprintf(masked, "")),
		"gecko":      startXrayManagedInbound(t, "hysteria", hysteriaUsers, fmt.Sprintf(masked, `,"packetSize":"512-1200"`)),
		"vless":      startXrayManagedInbound(t, "vless", vlessUsers, `{"network":"raw",`+tls+`}}`),
		"vless h3":   startXrayManagedInbound(t, "vless", vlessUsers, `{"network":"xhttp","xhttpSettings":{"path":"/x"},`+tls+`,"alpn":["h3"]}}`),
		"vmess":      startXrayManagedInbound(t, "vmess", fmt.Sprintf(`{"clients":[{"id":%q}]}`, testUUID), `{"network":"raw",`+tls+`}}`),
		"trojan":     startXrayManagedInbound(t, "trojan", `{"clients":[{"password":"pw"}]}`, `{"network":"raw",`+tls+`}}`),
		"ss":         startXrayManagedInbound(t, "shadowsocks", `{"method":"aes-256-gcm","password":"pw","network":"tcp,udp"}`, `{"network":"raw"}`),
	}
	echo := echoBody(t, "as written")

	for i, row := range rows {
		t.Run(fmt.Sprintf("%d %s", i, row.From), func(t *testing.T) {
			port, ok := ports[row.Server]
			if !ok {
				t.Fatalf("no server %q", row.Server)
			}
			link := row.Link
			if row.FM != nil {
				link += "&fm=" + url.QueryEscape(string(row.FM))
			}
			own := port
			if strings.Contains(link, ":443,20000-50000") {
				own = startXrayManagedInbound(t, "hysteria", hysteriaUsers, hysteria+"}")
			} else if row.Hops {
				own = freePort(t)
			}
			link = strings.NewReplacer("@server.example", "@127.0.0.1", "443", strconv.Itoa(own),
				"20000", strconv.Itoa(port), "50000", strconv.Itoa(port)).Replace(link)
			if !strings.Contains(link, fmt.Sprintf(":%d", own)) {
				link = strings.Replace(link, "@127.0.0.1", fmt.Sprintf("@127.0.0.1:%d", port), 1)
			}
			link = pins.Replace(link)

			for engine, carried := range map[string]*bool{"mihomo": row.Mihomo, "xray": row.Xray} {
				link := link
				if engine == "xray" && (carried == nil || *carried) && !strings.Contains(link, "pinSHA256=") && row.Server != "ss" {
					// It trusts no root of the test's. A pin would answer for a link that
					// asks to skip the check.
					link += "&pcs=" + pin
				}
				d, err := pinger.NewDialer(context.Background(), engine, link, nil)
				if carried != nil && !*carried {
					if err == nil {
						d.Release()
						t.Errorf("%s is said to carry it", engine)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s: %v", engine, err)
					continue
				}
				err = echoThrough(t, d, echo.Listener.Addr().String(), "as written")
				if noKey := strings.Contains(link, "dns-query"); noKey != (err != nil) {
					t.Errorf("%s: %v", engine, err)
				}
				d.Release()
			}
		})
	}
}

func echoThrough(t *testing.T, d *pinger.Dialer, addr, want string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := d.Dial(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"); err != nil {
		return err
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1024))
	if err != nil {
		return err
	}
	if string(body) != want {
		return fmt.Errorf("answered %q", body)
	}
	return nil
}
