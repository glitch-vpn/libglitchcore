//go:build integration && !no_mihomo && !no_xray

package smoke

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/listener/inbound"
)

func TestSmoke_Mihomo_Hysteria2(t *testing.T) {
	cert, key, _ := managedSelfSignedCert(t, "verified.example")
	if err := ca.AddCertificate(cert); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.ResetCertificate)
	echo := echoBody(t, "through hysteria")
	for _, test := range []string{"gecko", "ports", "mask hopping", "vcn"} {
		t.Run(test, func(t *testing.T) {
			port := freePort(t)
			opts := inbound.Hysteria2Option{
				BaseOption:  inboundOn("hy2", port),
				Users:       map[string]string{"test": testProtocolPassword},
				Certificate: cert, PrivateKey: key,
			}
			addr, query := port, "?sni=verified.example"
			var setting string
			switch test {
			case "gecko":
				opts.Obfs, opts.ObfsPassword = "gecko", "fixture"
				query += "&fragment=10-20,10-20,tlshello&noises=rand,10-20,1&obfs=salamander&obfs-password=fixture"
				setting = "&fm=" + url.QueryEscape(`{"tcp":[{"type":"header-custom"}],"udp":[{"type":"noise","settings":{"noise":[{"rand":"10-20"}]}},{"type":"salamander","settings":{"password":"fixture","packetSize":"512-1200"}}]}`)
			case "ports":
				query += "&hop-interval=10"
				setting = "&mport=" + strconv.Itoa(port)
			case "mask hopping":
				opts.Obfs, opts.ObfsPassword = "salamander", "op"
				query += "&obfs=salamander&obfs-password=op"
				setting = "&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"op"}},
					{"type":"udphop","settings":{"mode":"intervallocal,intervalremote","interval":"30","remotePorts":"`+strconv.Itoa(port)+`"}}],
					"quicParams":{"brutalUp":"50 mbps","brutalDown":"200 mbps","congestion":"brutal"}}`)
			case "vcn":
				query = "?sni=other.example"
				setting = "&vcn=verified.example"
			}
			in, err := inbound.NewHysteria2(&opts)
			if err != nil {
				t.Fatal(err)
			}
			listenInbound(t, in)
			if test == "ports" || test == "mask hopping" {
				addr = freePort(t)
			}
			base := "hy2://" + testProtocolPassword + "@127.0.0.1:" + strconv.Itoa(addr) + query
			for _, suffix := range []string{setting, ""} {
				d, err := pinger.NewDialer("mihomo", base+suffix)
				if err != nil {
					t.Fatal(err)
				}
				tr := &http.Transport{DialContext: d.Dial}
				client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
				resp, err := client.Get(echo.URL)
				if err == nil {
					body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1024))
					resp.Body.Close()
					if readErr != nil || string(body) != "through hysteria" {
						t.Error("unexpected echo response")
					}
				}
				tr.CloseIdleConnections()
				d.Release()
				if suffix != "" && err != nil {
					t.Fatalf("request through server: %v", err)
				}
				if suffix == "" && err == nil {
					t.Error("connected without the required setting")
				}
			}
		})
	}
}

// A server that never answers holds neither a dial past its deadline nor a stop.
func TestSmoke_Mihomo_Hysteria2SilentServer(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	port := silent.LocalAddr().(*net.UDPAddr).Port
	for _, query := range []string{"", "mport=" + strconv.Itoa(port-1) + "-" + strconv.Itoa(port), "obfs=gecko&obfs-password=fixture"} {
		d, err := pinger.NewDialer("mihomo", fmt.Sprintf("hy2://fixture@127.0.0.1:%d?insecure=1&%s", port, query))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		start := time.Now()
		if conn, err := d.Dial(ctx, "tcp", "127.0.0.1:9"); err == nil {
			conn.Close()
			t.Error("dialed through a silent server")
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("a dial given 300ms took %s", took)
		}
		cancel()

		ended := make(chan struct{})
		for range 8 {
			go func() {
				if conn, err := d.Dial(t.Context(), "tcp", "127.0.0.1:9"); err == nil {
					conn.Close()
				}
				ended <- struct{}{}
			}()
		}
		time.Sleep(100 * time.Millisecond)
		start = time.Now()
		d.Release()
		for range 8 {
			<-ended
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("a stop with dials under way took %s", took)
		}
	}
}
