//go:build integration && !no_xray

package smoke

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

// startHysteria2Server runs Xray's own server and returns a link to it without
// the password of its obfuscation.
func startHysteria2Server(t *testing.T, mask string) string {
	t.Helper()
	cert, key, pin := managedSelfSignedCert(t, "entry.test")
	// The server's own end of a connection must be gone before what is left is counted.
	stream := fmt.Sprintf(`{"network":"hysteria","hysteriaSettings":{"version":2,"auth":"pw"},
		"finalmask":{"udp":[%s],"quicParams":{"maxIdleTimeout":%d}},
		"security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":[%q],"key":[%q]}]}}`, mask, int(maskedServerIdle/time.Second), cert, key)
	port := startXrayManagedInbound(t, "hysteria", `{"version":2,"clients":[{"auth":"pw","email":"a"}]}`, stream)
	return "hy2://pw@127.0.0.1:" + strconv.Itoa(port) + "?sni=entry.test&pinSHA256=" + pin
}

// Hysteria's connection is the session's: a reset closes it and the next flow
// makes another, a stop leaves neither a socket nor a goroutine, and a ping of
// the same server ends without touching it.
func TestSmoke_XrayHysteria2Session(t *testing.T) {
	core.Initialize()
	body := strings.Repeat("x", 64<<10)
	target := echoBodyOn(t, "127.0.0.1", body)
	udpEcho := udpEchoServer(t)
	ev := captureEvents(t)
	session := func(t *testing.T, link string) {
		u, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		var sockets atomic.Int32
		u.Host = tapDatagrams(t, u.Host, func([]byte) { sockets.Add(1) }).String()
		link = u.String()
		port := startEngineInProxyMode(t, "xray", link, map[string]string{
			"disableIPv6": "1", "probeUrl": target.URL, "resolveExternalIp": "0",
		}, nil)
		ev.waitFor(t, core.EngineConnected, 30*time.Second)
		dialer := socksDialer(t, port)
		for round := range 2 {
			fetchOnce(t, dialer, target.URL, len(body))
			if !socksUDPRelays(t, port, "", "", udpEcho) {
				t.Error("no UDP came back")
			}
			conn := holdOpen(t, dialer, target.Listener.Addr().String())
			if got := sockets.Load(); got != int32(round+1) {
				t.Fatalf("after %d resets, opened %d UDP sockets", round, got)
			}
			core.EngineResetConnections()
			requireClosedByPeer(t, conn)
		}
		conn := holdOpen(t, dialer, target.Listener.Addr().String())
		if ping := pinger.Measure(pinger.Request{Links: []string{link}, Engine: "xray", ProbeURL: target.URL, TimeoutMs: 5000})[0]; !ping.Alive {
			t.Errorf("ping beside the session: %+v", ping)
		}
		time.Sleep(3 * time.Second) // Xray looks for clients to close every second
		fetchOnce(t, dialer, target.URL, len(body))
		if got := sockets.Load(); got != 4 {
			t.Errorf("two resets and a separate ping opened %d UDP sockets, want 4", got)
		}
		stopEngine(t, "xray")
		requireClosedByPeer(t, conn)
		ev.reset()
	}
	settled := func() (goroutines, sockets int) {
		time.Sleep(maskedServerIdle + time.Second)
		return settledResources()
	}
	t.Run("warm up", func(t *testing.T) { session(t, startHysteria2Server(t, "")) })
	baseGoroutines, baseSockets := settled()
	const salamander = `{"type":"salamander","settings":{"password":"fixture"%s}}`
	servers := []struct{ name, mask, query string }{
		{"plain", "", ""},
		{"salamander", fmt.Sprintf(salamander, ""), "&obfs=salamander&obfs-password=fixture"},
		{"gecko", fmt.Sprintf(salamander, `,"packetSize":"512-1200"`), "&obfs=gecko&obfs-password=fixture"},
		{"brutal", "", "&up=100&down=100"},
	}
	for _, server := range servers {
		t.Run(server.name, func(t *testing.T) {
			link := startHysteria2Server(t, server.mask)
			reasons := map[int]string{0: "auth failed"}
			without := []string{strings.Replace(link, "pw@", "other@", 1) + server.query}
			if server.name == "plain" {
				base, _, _ := strings.Cut(link, "&pinSHA256=")
				without = append(without, base, base+"&pinSHA256="+strings.Repeat("0", 64))
				reasons[1], reasons[2] = "certificate", "cert"
			}
			if server.name == "gecko" {
				without = append(without, link+strings.Replace(server.query, "gecko", "salamander", 1))
			}
			if server.mask != "" {
				without = append(without, link)
			}
			for i, result := range pinger.Measure(pinger.Request{Links: without, Engine: "xray", ProbeURL: target.URL, TimeoutMs: 1500}) {
				if result.Alive {
					t.Errorf("connected to %s without what it asks for", server.name)
				}
				if !strings.Contains(result.Error, reasons[i]) {
					t.Errorf("%s: the ping says %q, want %q", server.name, result.Error, reasons[i])
				}
			}
			session(t, link+server.query)
		})
	}
	goroutines, sockets := settled()
	t.Logf("goroutines %d -> %d, sockets %d -> %d", baseGoroutines, goroutines, baseSockets, sockets)
	assertNothingLeft(t, len(servers), goroutines-baseGoroutines, sockets-baseSockets)
}

func TestSmoke_XrayHysteria2SilentServer(t *testing.T) {
	silent := udpSink(t)
	d, err := pinger.NewDialer(context.Background(), "xray", fmt.Sprintf("hy2://pw@127.0.0.1:%d?sni=entry.test", silent), nil)
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	for range 8 {
		go func() {
			defer func() { ended <- struct{}{} }()
			conn, err := d.Dial(t.Context(), "tcp", "127.0.0.1:9")
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = conn.Write([]byte("hello"))
			_, _ = conn.Read(make([]byte, 1))
		}()
	}
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	d.Release()
	for range 8 {
		<-ended
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("a stop with dials under way took %s", took)
	}
}
