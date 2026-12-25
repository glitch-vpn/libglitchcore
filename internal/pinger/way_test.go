//go:build !no_xray && !no_mihomo

package pinger

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
)

// wayLinks are one link of each protocol and transport that opens sockets in a
// way of its own, to a host on port.
func wayLinks(host string, port int) map[string]string {
	const id = "11111111-1111-1111-1111-111111111111"
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
	at := fmt.Sprintf("%s:%d", host, port)
	document := func(scheme, payload string) string {
		link, err := documentlink.Encode(scheme, "", []byte(payload))
		if err != nil {
			panic(err)
		}
		return link
	}
	mieru := "mierus://alice:pw@" + host + "?profile=p&port=" + strconv.Itoa(port) + "&protocol="
	return map[string]string{
		"mihomo mieru tcp":  mieru + "TCP",
		"mihomo mieru udp":  mieru + "UDP",
		"xray wireguard":    document(documentlink.Xray, fmt.Sprintf(`[{"protocol":"wireguard","settings":{"address":["10.66.0.2/32"],"secretKey":%q,"peers":[{"publicKey":%q,"endpoint":%q}]}}]`, key, key, at)),
		"mihomo document":   document(documentlink.Mihomo, fmt.Sprintf(`[{"type":"hysteria2","server":%q,"port":%d,"password":"pw","sni":"a.test"}]`, host, port)),
		"pinned hysteria2":  "hysteria2://pw@" + at + "?sni=a.test#s",
		"xray vless":        "vless://" + id + "@" + at + "?type=tcp&security=tls&sni=a.test#s",
		"xray trojan ws":    "trojan://pw@" + at + "?type=ws&security=tls&sni=a.test#s",
		"xray grpc":         "vless://" + id + "@" + at + "?type=grpc&security=tls&sni=a.test&serviceName=s#s",
		"xray xhttp":        "vless://" + id + "@" + at + "?type=xhttp&security=tls&sni=a.test#s",
		"xray xhttp h3":     "vless://" + id + "@" + at + "?type=xhttp&security=tls&sni=a.test&alpn=h3#s",
		"xray shadowsocks":  "ss://YWVzLTI1Ni1nY206cHc=@" + at + "#s",
		"xray hysteria2":    "hysteria2://pw@" + at + "?sni=a.test#s",
		"mihomo tuic":       "tuic://" + id + ":pw@" + at + "?sni=a.test#s",
		"mihomo anytls":     "anytls://pw@" + at + "?sni=a.test#s",
		"mihomo wireguard":  "[Interface]\nPrivateKey = " + key + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + key + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = " + at + "\n",
		"pinned vless":      "vless://" + id + "@" + at + "?type=tcp&security=tls&sni=a.test#s",
		"pinned trojan":     "trojan://pw@" + at + "?type=ws&security=tls&sni=a.test#s",
		"pinned xhttp h3":   "vless://" + id + "@" + at + "?type=xhttp&security=tls&sni=a.test&alpn=h3#s",
		"pinned shadowsock": "ss://YWVzLTI1Ni1nY206cHc=@" + at + "#s",
	}
}

func pinnedEngine(name string) string {
	if strings.HasPrefix(name, "pinned") {
		return "mihomo"
	}
	return ""
}

// silentServer takes TCP and UDP on one loopback port, answers nothing and
// counts who came.
func silentServer(t *testing.T) (port int, arrived *atomic.Int32) {
	t.Helper()
	arrived = &atomic.Int32{}
	var listener net.Listener
	var packets net.PacketConn
	port, err := loopbackport.Retry(func(port int) error {
		var err error
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		if listener, err = net.Listen("tcp4", address); err != nil {
			return err
		}
		if packets, err = net.ListenPacket("udp4", address); err != nil {
			_ = listener.Close()
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close(); _ = packets.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			arrived.Add(1)
			_ = conn.Close()
		}
	}()
	go func() {
		b := make([]byte, 2048)
		for {
			if _, _, err := packets.ReadFrom(b); err != nil {
				return
			}
			arrived.Add(1)
		}
	}()
	return port, arrived
}

func measureBy(ctx context.Context, way *Way, name, link string, timeoutMs int) Result {
	return MeasureWithResults(ctx, Request{
		Engine: pinnedEngine(name), Links: []string{link}, ProbeURL: "http://site.test/", TimeoutMs: timeoutMs,
		SessionSettings: SessionSettings{Way: way},
	}, nil, nil)[0]
}

func TestEachServerIsFoundAndReachedTheWaysWay(t *testing.T) {
	port, arrived := silentServer(t)
	for name, link := range wayLinks("server.invalid", port) {
		t.Run(name, func(t *testing.T) {
			arrived.Store(0)
			var asked, bound atomic.Int32
			way := &Way{
				Lookup: func(_ context.Context, host string) ([]net.IP, error) {
					if name == "xray wireguard" && host == "site.test" {
						return []net.IP{net.IPv4(192, 0, 2, 9)}, nil // its flow needs an address
					}
					if host != "server.invalid" {
						t.Errorf("the device's resolvers were asked for %q", host)
					}
					asked.Add(1)
					return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
				},
				Interface: func(address netip.Addr) (string, error) {
					if address != netip.MustParseAddr("127.0.0.1") {
						t.Errorf("a socket was opened to %s", address)
					}
					bound.Add(1)
					return "", nil
				},
				InUse: func(string) bool { return false },
			}
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			go func() {
				for ctx.Err() == nil && arrived.Load() == 0 {
					time.Sleep(10 * time.Millisecond)
				}
				stop()
			}()
			result := measureBy(ctx, way, name, link, 10_000)
			if result.Alive || result.Error == ErrNotMeasured.Error() {
				t.Errorf("a server that answers nothing gave %+v", result)
			}
			if asked.Load() != 1 {
				t.Errorf("its name was looked up %d times, want once", asked.Load())
			}
			if arrived.Load() == 0 {
				t.Error("nothing reached the server at the address the way gave")
			}
			if bound.Load() < 2 {
				t.Error("a socket was opened without asking for its interface")
			}
		})
	}
}

func TestNoSocketOpensPastARefusedInterface(t *testing.T) {
	port, arrived := silentServer(t)
	for name, link := range wayLinks("127.0.0.1", port) {
		for how, lose := range map[string]func(call int32) (string, error){
			"refused":             func(int32) (string, error) { return "", ErrNotMeasured },
			"refused at the dial": func(call int32) (string, error) { return "", map[bool]error{true: ErrNotMeasured}[call > 1] },
			"gone":                func(int32) (string, error) { return "no such interface", nil },
		} {
			if how == "gone" && (strings.HasPrefix(name, "mihomo") || strings.HasPrefix(name, "pinned")) {
				continue // mihomo binds no UDP socket to a loopback server: the next test
			}
			t.Run(name+" "+how, func(t *testing.T) {
				arrived.Store(0)
				var calls atomic.Int32
				result := measureBy(context.Background(), &Way{
					Lookup:    func(context.Context, string) ([]net.IP, error) { return []net.IP{net.IPv4(192, 0, 2, 9)}, nil },
					Interface: func(netip.Addr) (string, error) { return lose(calls.Add(1)) },
					InUse:     func(string) bool { return false },
				}, name, link, 700)
				if result.Alive || how == "refused" && result.Error != ErrNotMeasured.Error() {
					t.Errorf("got %+v", result)
				}
				if calls.Load() == 0 || arrived.Load() != 0 {
					t.Errorf("%d packets or connections reached the server, the interface was asked for %d times", arrived.Load(), calls.Load())
				}
			})
		}
	}
}

func TestMihomoOpensNoDatagramSocketOnAMissingInterface(t *testing.T) {
	way := &Way{Interface: func(netip.Addr) (string, error) { return "no such interface", nil }}
	conn, err := mihomoWayOut{way.forLink()}.ListenPacket(context.Background(), "udp", "", netip.MustParseAddrPort("192.0.2.1:443"))
	if err == nil {
		_ = conn.Close()
		t.Error("the socket was left unbound")
	}
}

func TestWhatIsNotMeasuredIsNotDead(t *testing.T) {
	const link = "vless://11111111-1111-1111-1111-111111111111@server.invalid:1?type=tcp&security=tls#s"
	way := func(lookup error) *Way {
		return &Way{
			Lookup:    func(context.Context, string) ([]net.IP, error) { return nil, lookup },
			Interface: func(netip.Addr) (string, error) { return "", nil },
			InUse:     func(link string) bool { return strings.HasPrefix(link, "wireguard:") },
		}
	}
	refused := errors.New("no such name")
	for _, c := range []struct {
		name, engine, link string
		lookup             error
		want               bool
	}{
		{"xray, no resolver answers", "", link, ErrNotMeasured, true},
		{"mihomo, no resolver answers", "mihomo", link, ErrNotMeasured, true},
		{"xray, no such name", "", link, refused, false},
		{"mihomo, no such name", "mihomo", link, refused, false},
		{"the session's own key", "", "wireguard://key@server.invalid:1", refused, true},
		{"an ECH list to look up", "mihomo", "trojan://pw@server.invalid:1?security=tls&ech=1#s", refused, true},
	} {
		got := Measure(Request{Engine: c.engine, Links: []string{c.link}, TimeoutMs: 500, SessionSettings: SessionSettings{Way: way(c.lookup)}})[0]
		if got.Alive || got.Error == "" || (got.Error == ErrNotMeasured.Error()) != c.want {
			t.Errorf("%s: %+v, want not measured: %v", c.name, got, c.want)
		}
	}
}

func TestARunThatEndsLeavesNoServerDead(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0") // takes connections and says nothing
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	ctx, end := context.WithCancelCause(context.Background())
	time.AfterFunc(200*time.Millisecond, func() { end(ErrNotMeasured) })
	link := fmt.Sprintf("vless://11111111-1111-1111-1111-111111111111@%s?type=tcp&security=tls#s", listener.Addr())
	way := &Way{Interface: func(netip.Addr) (string, error) { return "", nil }, InUse: func(string) bool { return false }}
	results := MeasureWithResults(ctx, Request{Links: []string{link}, TimeoutMs: 5000, SessionSettings: SessionSettings{Way: way}}, nil, nil)
	if len(results) != 1 || results[0].Error != ErrNotMeasured.Error() {
		t.Errorf("got %+v", results)
	}
}
