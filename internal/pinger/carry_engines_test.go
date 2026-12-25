//go:build !no_xray && !no_mihomo

package pinger

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	xrayCore "github.com/xtls/xray-core/core"

	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
)

const (
	testUser        = "b831381d-6324-4d53-ad4f-8cda48b30811"
	testRealityName = "reality.test"
)

// steadyPage serves a page the check takes for a steady one.
func steadyPage(t testing.TB) (page string, requests *atomic.Int32) {
	requests = new(atomic.Int32)
	port := serve(t, func(conn net.Conn) {
		answerPage(conn, func(request int, w io.Writer) bool {
			requests.Add(1)
			return answerAlways(request, w)
		})
	})
	page = fmt.Sprintf("http://127.0.0.1:%d/generate_204", port)
	steadyPages[page] = true
	t.Cleanup(func() { delete(steadyPages, page) })
	return page, requests
}

func shortenCarrySilence(t *testing.T) {
	usual := carrySilence
	carrySilence = time.Second
	t.Cleanup(func() { carrySilence = usual })
}

func vlessServer(t testing.TB, flow, stream string) int {
	t.Helper()
	var server *xrayCore.Instance
	port, err := loopbackport.Retry(func(port int) (err error) {
		server, err = xrayCore.StartInstance("json", fmt.Appendf(nil, `{
			"log":{"logLevel":"none"},
			"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q,"flow":%q}],"decryption":"none"},"streamSettings":%s}],
			"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
		}`, port, testUser, flow, stream))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return port
}

type cutLink struct {
	engines  []string
	server   int
	link     string // with a verb for the port
	settings SessionSettings
}

func cutLinks(t testing.TB) map[string]cutLink {
	both := []string{"xray", "mihomo"}
	decoy := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(decoy.Close)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain := vlessServer(t, "", `{"network":"tcp"}`)
	vision := vlessServer(t, "xtls-rprx-vision", fmt.Sprintf(`{"network":"tcp","security":"reality","realitySettings":{"dest":%q,"serverNames":[%q],"privateKey":%q,"shortIds":[""]}}`,
		decoy.Listener.Addr(), testRealityName, base64.RawURLEncoding.EncodeToString(key.Bytes())))
	base := "vless://" + testUser + "@127.0.0.1:%d?"
	return map[string]cutLink{
		"SOCKS": {both, socksServer(t), "socks://127.0.0.1:%d#exit", SessionSettings{}},
		"TCP":   {both, plain, base + "type=tcp&security=none", SessionSettings{}},
		"mux":   {both[:1], plain, base + "type=tcp&security=none", SessionSettings{MuxConcurrency: 8}},
		"Vision": {both, vision, base + "type=tcp&security=reality&flow=xtls-rprx-vision&fp=chrome&sni=" + testRealityName +
			"&pbk=" + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), SessionSettings{Fingerprint: "firefox"}},
		"WebSocket": {both, vlessServer(t, "", `{"network":"ws","wsSettings":{"path":"/ws"}}`), base + "type=ws&path=/ws&security=none", SessionSettings{}},
		"gRPC":      {both, vlessServer(t, "", `{"network":"grpc","grpcSettings":{"serviceName":"svc"}}`), base + "type=grpc&serviceName=svc&security=none", SessionSettings{}},
	}
}

func TestMeasure_ACutServerIsDeadAndTheSameServerUncutIsNot(t *testing.T) {
	shortenCarrySilence(t)
	page, _ := steadyPage(t)
	links := cutLinks(t)
	// A fresh REALITY server holds its clients while it measures its decoy.
	vision := links["Vision"]
	Measure(Request{Links: []string{fmt.Sprintf(vision.link, vision.server)}, ProbeURL: page, TimeoutMs: 20000})

	for name, link := range links {
		for _, engine := range link.engines {
			for place, tt := range map[string]struct {
				between *network
				alive   bool
			}{
				"25 packets":    {&network{packets: 25, delay: 10 * time.Millisecond}, false},
				"16 KiB":        {&network{downBytes: 16 << 10, delay: 10 * time.Millisecond}, false},
				"uncut":         {&network{delay: 10 * time.Millisecond}, true},
				"uncut and far": {&network{delay: 150 * time.Millisecond}, true},
			} {
				t.Run(fmt.Sprintf("%s/%s/%s", name, engine, place), func(t *testing.T) {
					t.Parallel()
					start := time.Now()
					between := tt.between
					result := Measure(Request{
						Engine: engine, Links: []string{fmt.Sprintf(link.link, between.relay(t, link.server))},
						ProbeURL: page, CheckCut: true, SessionSettings: link.settings,
					})[0]
					if result.Alive != tt.alive || !tt.alive && result.Error != ErrCut.Error() {
						t.Errorf("alive %v: %s", result.Alive, result.Error)
					}
					t.Logf("%s: %.1f s, %d ms, %d packets, %d bytes up, %d down", t.Name(), time.Since(start).Seconds(),
						result.DelayMs, between.carried.Load(), between.up.Load(), between.down.Load())
				})
			}
		}
	}
}

// Through the session's own tunnel every row would show the cut of the server
// in use.
func TestMeasure_ThroughTheTunnelAsksForTheDelayAlone(t *testing.T) {
	shortenCarrySilence(t)
	page, requests := steadyPage(t)
	cut := &network{packets: 25}
	link := fmt.Sprintf("socks://127.0.0.1:%d#exit", cut.relay(t, socksServer(t)))
	stands := false
	for name, throughTunnel := range map[string]func() bool{
		"from the start": func() bool { return true },
		"from the check": func() bool {
			defer func() { stands = true }()
			return stands
		},
	} {
		requests.Store(0)
		result := Measure(Request{Links: []string{link}, ProbeURL: page, CheckCut: true, ThroughTunnel: throughTunnel})[0]
		if !result.Alive || name == "from the start" && requests.Load() != probeSamples {
			t.Errorf("%s: alive %v after %d requests: %s", name, result.Alive, requests.Load(), result.Error)
		}
	}
}

// A ping led round the tunnel meets the cut of its own server, on every
// connection of the check.
func TestMeasure_PastTheTunnelACutServerIsDead(t *testing.T) {
	shortenCarrySilence(t)
	page, _ := steadyPage(t)
	for _, engine := range []string{"xray", "mihomo"} {
		for place, tt := range map[string]struct {
			between   *network
			alive     bool
			leastAsks int32
		}{
			"cut":   {&network{packets: 25}, false, 4},
			"uncut": {&network{}, true, 2},
		} {
			t.Run(engine+"/"+place, func(t *testing.T) {
				t.Parallel()
				var asked atomic.Int32
				result := Measure(Request{
					Engine: engine, Links: []string{fmt.Sprintf("socks://server.test:%d#exit", tt.between.relay(t, socksServer(t)))},
					ProbeURL: page, CheckCut: true, ThroughTunnel: func() bool { return true },
					Way: func(_ context.Context, host string) (netip.Addr, string, error) {
						if host == "server.test" {
							asked.Add(1)
						}
						return netip.MustParseAddr("127.0.0.1"), "", nil
					},
				})[0]
				if result.Alive != tt.alive || !tt.alive && result.Error != ErrCut.Error() || asked.Load() < tt.leastAsks {
					t.Errorf("the way was asked for %d times, %+v", asked.Load(), result)
				}
			})
		}
	}
}

func TestMeasure_WithoutBeingAskedACutServerGivesItsDelayAlone(t *testing.T) {
	shortenCarrySilence(t)
	page, requests := steadyPage(t)
	cut := &network{packets: 25}
	link := fmt.Sprintf("socks://127.0.0.1:%d#exit", cut.relay(t, socksServer(t)))
	for _, engine := range []string{"xray", "mihomo"} {
		requests.Store(0)
		result := Measure(Request{Engine: engine, Links: []string{link}, ProbeURL: page})[0]
		if !result.Alive || requests.Load() != probeSamples {
			t.Errorf("%s: alive %v after %d requests: %s", engine, result.Alive, requests.Load(), result.Error)
		}
	}
}

func TestALinkWithOneTunnelIsAskedForTheDelayAlone(t *testing.T) {
	page, _ := steadyPage(t)
	links := wayLinks("127.0.0.1", 9)
	for name, checked := range map[string]bool{
		"xray wireguard": false, "mihomo wireguard": false, "xray vless": true, "mihomo document": true, "pinned vless": true,
	} {
		engine := lookup(links[name]).engine
		if pinned := pinnedEngine(name); pinned != "" {
			engine = pinned
		}
		if got := (Request{CheckCut: true}).canCheckCarry(engine, links[name], page); got != checked {
			t.Errorf("%s: checked %v", name, got)
		}
	}
}

func TestMeasure_AsTheSessionDials(t *testing.T) {
	t.Run("mux", func(t *testing.T) {
		server := vlessServer(t, "", `{"network":"tcp"}`)
		page, _ := steadyPage(t)
		for concurrency, want := range map[int]int32{0: 2, 8: 1} {
			var connections atomic.Int32
			port := serve(t, func(client net.Conn) {
				connections.Add(1)
				upstream, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(server)))
				if err != nil {
					client.Close()
					return
				}
				new(network).join(client, upstream)
			})
			_, dial, release, err := dialFor(t.Context(), "xray", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=none", testUser, port),
				SessionSettings{MuxConcurrency: concurrency}, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if _, err := probe(t.Context(), page, dial); err != nil {
					t.Error(err)
				}
			}
			release()
			if connections.Load() != want {
				t.Errorf("mux %d: %d connections for two flows, want %d", concurrency, connections.Load(), want)
			}
		}
	})
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run("fingerprint/"+engine, func(t *testing.T) {
			for fingerprint, chrome := range map[string]bool{"": true, "firefox": false} {
				hellos := make(chan []byte, 8)
				port := serve(t, func(conn net.Conn) {
					defer conn.Close()
					hello := make([]byte, 80)
					if _, err := io.ReadFull(conn, hello); err == nil {
						hellos <- hello
					}
				})
				Measure(Request{Engine: engine, Links: []string{fmt.Sprintf("trojan://secret@127.0.0.1:%d?security=tls&sni=entry.test&fp=chrome", port)},
					ProbeURL: "http://page.test/", TimeoutMs: 2000, SessionSettings: SessionSettings{Fingerprint: fingerprint}})
				select {
				case hello := <-hellos:
					// Record and handshake headers, version, random, session id, the suites' length.
					first := hello[5+4+2+32+1+int(hello[43])+2]
					if greased := first&0x0f == 0x0a; greased != chrome {
						t.Errorf("fingerprint %q: the first suite starts with %#x", fingerprint, first)
					}
				case <-time.After(time.Second):
					t.Error("no hello")
				}
			}
		})
	}
}

func TestCheckCarry_LeavesNoEngineOpen(t *testing.T) {
	var opened, released atomic.Int32
	cut := &network{packets: 25}
	open := func(context.Context) (dialFunc, func(), error) {
		opened.Add(1)
		return func(context.Context, string, string) (net.Conn, error) {
			client, clientSide := net.Pipe()
			serverSide, server := net.Pipe()
			cut.join(clientSide, serverSide)
			go answerPage(server, answerAlways)
			return client, nil
		}, func() { released.Add(1) }, nil
	}
	if verdict := checkCarry(t.Context(), open, "http://page.test/", 200*time.Millisecond); verdict != carryCut || opened.Load() != 3 || released.Load() != 3 {
		t.Errorf("verdict %d, opened %d, released %d", verdict, opened.Load(), released.Load())
	}
}
