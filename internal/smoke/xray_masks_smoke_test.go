//go:build integration && !no_xray

package smoke

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

const maskedServerIdle = 4 * time.Second

const (
	headerMask = `{"tcp":[{"type":"header-custom","settings":{
		"clients":[[{"packet":[71,76],"capture":"hello"},{"rand":6}]],
		"servers":[[{"type":"str","packet":"ok"},{"reuse":"hello"}]]}}]}`
	sudokuMask = `{"tcp":[{"type":"sudoku","settings":{"password":"fixture-sudoku","ascii":"prefer_entropy"}}]}`
	// The PROXY header goes inside the custom one, so the dial itself waits for
	// the server's answer.
	proxiedHeaderMask = `{"tcp":[{"type":"proxy-protocol"},{"type":"header-custom","settings":{
		"clients":[[{"packet":[71,76]}]],"servers":[[{"packet":[111,107]}]]}}]}`
	fragmentMask = `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"5-10","delay":"1-2","maxSplit":"8"}}]}`
)

// maskedServer is a VLESS server under stream and mask, and the link to it
// without the mask.
type maskedServer struct {
	name, stream, query, mask string
	// Set where the server answers without the mask too: whether what a client
	// sends first wears it.
	worn func(first []byte) bool
}

func maskedServers(t *testing.T) []maskedServer {
	t.Helper()
	cert, key, pin := managedSelfSignedCert(t, "entry.test")
	tls := func(alpn string) string {
		return fmt.Sprintf(`"security":"tls","tlsSettings":{"alpn":[%q],"certificates":[{"certificate":[%q],"key":[%q]}]}`, alpn, cert, key)
	}
	tlsQuery := "&security=tls&sni=entry.test&pcs=" + pin
	h3 := func(name, udp string, worn func([]byte) bool) maskedServer {
		return maskedServer{
			name:   name,
			stream: `"network":"xhttp","xhttpSettings":{"path":"/m"},` + tls("h3"),
			query:  "type=xhttp&path=%2Fm&alpn=h3" + tlsQuery,
			mask:   `{"udp":[` + udp + `]}`,
			worn:   worn,
		}
	}
	fragmented := func(first []byte) bool {
		return first[0] == 22 && binary.BigEndian.Uint16(first[3:]) <= 10
	}
	noised := func(first []byte) bool { return len(first) <= 20 }
	return []maskedServer{
		{name: "header-custom raw", stream: `"network":"tcp"`, query: "type=tcp&security=none", mask: headerMask},
		{name: "sudoku raw", stream: `"network":"tcp"`, query: "type=tcp&security=none", mask: sudokuMask},
		{name: "proxy-protocol raw", stream: `"network":"tcp"`, query: "type=tcp&security=none", mask: `{"tcp":[{"type":"proxy-protocol"}]}`},
		{name: "header-custom under proxy-protocol", stream: `"network":"tcp"`, query: "type=tcp&security=none", mask: proxiedHeaderMask},
		{name: "header-custom under proxy-protocol gRPC", stream: `"network":"grpc","grpcSettings":{"serviceName":"m"}`, query: "type=grpc&serviceName=m&security=none", mask: proxiedHeaderMask},
		{name: "header-custom gRPC", stream: `"network":"grpc","grpcSettings":{"serviceName":"m"},` + tls("h2"), query: "type=grpc&serviceName=m&alpn=h2" + tlsQuery, mask: headerMask},
		{name: "sudoku gRPC", stream: `"network":"grpc","grpcSettings":{"serviceName":"m"}`, query: "type=grpc&serviceName=m&security=none", mask: sudokuMask},
		{name: "fragment gRPC", stream: `"network":"grpc","grpcSettings":{"serviceName":"m"},` + tls("h2"), query: "type=grpc&serviceName=m&alpn=h2" + tlsQuery, mask: fragmentMask, worn: fragmented},
		{name: "fragment WebSocket", stream: `"network":"ws","wsSettings":{"path":"/m"},` + tls("http/1.1"), query: "type=ws&path=%2Fm&alpn=http%2F1.1" + tlsQuery, mask: fragmentMask, worn: fragmented},
		h3("salamander H3", `{"type":"salamander","settings":{"password":"fixture-salamander"}}`, nil),
		h3("gecko H3", `{"type":"salamander","settings":{"password":"fixture-gecko","packetSize":"512-1200"}}`, nil),
		h3("mkcp-legacy H3", `{"type":"mkcp-legacy","settings":{"header":"wechat"}}`, nil),
		h3("mkcp-legacy seed H3", `{"type":"mkcp-legacy","settings":{"value":"fixture-seed"}}`, nil),
		h3("header-custom H3", `{"type":"header-custom","settings":{"client":[{"packet":[1,2,3]}],"server":[{"packet":[4,5]}]}}`, nil),
		h3("sudoku H3", `{"type":"sudoku","settings":{"password":"fixture-sudoku"}}`, nil),
		h3("noise H3", `{"type":"noise","settings":{"noise":[{"rand":"10-20","delay":"1-2"}]}}`, noised),
	}
}

func (s maskedServer) start(t *testing.T) (link string) {
	t.Helper()
	// The server's own end of a QUIC connection must be gone before what is left is counted.
	mask := strings.TrimSuffix(s.mask, "}") + `,"quicParams":{"maxIdleTimeout":` + strconv.Itoa(int(maskedServerIdle/time.Second)) + `}}`
	settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
	port := startXrayManagedInbound(t, "vless", settings, fmt.Sprintf(`{%s,"finalmask":%s}`, s.stream, mask))
	return fmt.Sprintf("vless://%s@127.0.0.1:%d?%s", testUUID, port, s.query)
}

// tapServer relays link's server and tells what each client sent it first: a
// datagram, or the header of a TLS record.
func tapServer(t *testing.T, link, network string) (tapped string, firsts func() [][]byte) {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen [][]byte
	record := func(first []byte) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, slices.Clone(first))
	}
	var addr net.Addr
	if network == "udp" {
		addr = tapDatagrams(t, u.Host, record)
	} else {
		addr = tapStreams(t, u.Host, record)
	}
	u.Host = addr.String()
	return u.String(), func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

func tapStreams(t *testing.T, server string, record func([]byte)) net.Addr {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				first := make([]byte, 5)
				if _, err := io.ReadFull(client, first); err != nil {
					return
				}
				record(first)
				upstream, err := net.Dial("tcp", server)
				if err != nil {
					return
				}
				defer upstream.Close()
				if _, err := upstream.Write(first); err != nil {
					return
				}
				go func() {
					_, _ = io.Copy(upstream, client)
					upstream.Close()
				}()
				_, _ = io.Copy(client, upstream)
			}()
		}
	}()
	return listener.Addr()
}

func tapDatagrams(t *testing.T, server string, record func([]byte)) net.Addr {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { front.Close(); <-done })
	go func() {
		defer close(done)
		upstreams := map[string]net.Conn{}
		defer func() {
			for _, upstream := range upstreams {
				upstream.Close()
			}
		}()
		packet := make([]byte, 64<<10)
		for {
			n, client, err := front.ReadFrom(packet)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Windows reports a client that has gone as an error of the next read.
			if err != nil {
				continue
			}
			upstream := upstreams[client.String()]
			if upstream == nil {
				record(packet[:n])
				if upstream, err = net.Dial("udp", server); err != nil {
					return
				}
				upstreams[client.String()] = upstream
				go func() {
					answer := make([]byte, 64<<10)
					for {
						n, err := upstream.Read(answer)
						if errors.Is(err, net.ErrClosed) {
							return
						}
						if err == nil {
							_, _ = front.WriteTo(answer[:n], client)
						}
					}
				}()
			}
			_, _ = upstream.Write(packet[:n])
		}
	}()
	return front.LocalAddr()
}

// A mask's connections are the session's: a reset closes them and the next one
// connects, and a stop leaves neither a socket nor a goroutine.
func TestSmoke_XrayMaskedSession(t *testing.T) {
	core.Initialize()
	body := strings.Repeat("x", 64<<10)
	target := echoBodyOn(t, "127.0.0.1", body)
	ev := captureEvents(t)
	session := func(t *testing.T, link string) {
		port := startEngineInProxyMode(t, "xray", link, map[string]string{
			"disableIPv6": "1", "probeUrl": target.URL, "resolveExternalIp": "0",
		}, nil)
		ev.waitFor(t, core.EngineConnected, 30*time.Second)
		dialer := socksDialer(t, port)
		held := func() net.Conn {
			fetchOnce(t, dialer, target.URL, len(body))
			return holdOpen(t, dialer, target.Listener.Addr().String())
		}
		for range 2 {
			conn := held()
			core.EngineResetConnections()
			requireClosedByPeer(t, conn)
		}
		conn := held()
		stopEngine(t, "xray")
		requireClosedByPeer(t, conn)
		ev.reset()
	}
	// A server's end of a QUIC connection goes with its idle timeout.
	settled := func() (goroutines, sockets int) {
		time.Sleep(maskedServerIdle + time.Second)
		return settledResources()
	}
	servers := maskedServers(t)
	// A stopped gRPC session starts the sweep of its clients, which every later one prolongs.
	t.Run("one-time pools and the client sweep", func(t *testing.T) {
		server := servers[slices.IndexFunc(servers, func(s maskedServer) bool { return s.name == "sudoku gRPC" })]
		plain := server.start(t)
		session(t, plain+"&fm="+url.QueryEscape(server.mask))
	})
	baseGoroutines, baseSockets := settled()
	sessions := 0
	for _, server := range servers {
		t.Run(server.name, func(t *testing.T) {
			plain := server.start(t)
			bare := pinger.Request{Links: []string{plain}, Engine: "xray", ProbeURL: target.URL, TimeoutMs: 1500}
			var unmasked, sent func() [][]byte
			if server.worn != nil {
				network := "tcp"
				if strings.HasPrefix(server.mask, `{"udp"`) {
					network = "udp"
				}
				bare.Links[0], unmasked = tapServer(t, plain, network)
				plain, sent = tapServer(t, plain, network)
			}
			if alive := pinger.Measure(bare)[0].Alive; alive != (server.worn != nil) {
				t.Fatalf("without the mask the server answers: %t", alive)
			}
			again := 2
			if strings.HasSuffix(server.name, " H3") && server.name != "salamander H3" {
				again = 1 // these differ from it in the mask alone
			}
			for range again {
				session(t, plain+"&fm="+url.QueryEscape(server.mask))
				sessions++
			}
			if server.worn == nil {
				return
			}
			if first := unmasked(); len(first) == 0 || slices.ContainsFunc(first, server.worn) {
				t.Errorf("a client without the mask sent first %x", first)
			}
			first := sent()
			if len(first) == 0 {
				t.Error("no session reached the server")
			}
			for _, sent := range first {
				if !server.worn(sent) {
					t.Errorf("a masked session sent first %d bytes, %x", len(sent), sent[:5])
				}
			}
		})
	}
	goroutines, sockets := settled()
	t.Logf("goroutines %d -> %d, sockets %d -> %d", baseGoroutines, goroutines, baseSockets, sockets)
	assertNothingLeft(t, sessions, goroutines-baseGoroutines, sockets-baseSockets)
}

// The masked server's own port is closed in the link: only the hop before it
// knows the way there.
func TestSmoke_XrayMaskedLaterHop(t *testing.T) {
	core.Initialize()
	target := echoBodyOn(t, "127.0.0.1", "through both")
	mkcp := maskedServer{name: "mKCP", stream: `"network":"kcp"`, query: "type=kcp&security=none", mask: `{"udp":[` + legacySeedMask + `,` + legacyWeChatMask + `]}`}
	hysteria2 := maskedServer{name: "Hysteria2", mask: "{}"}
	for _, server := range append(maskedServers(t), mkcp, hysteria2) {
		if !slices.Contains([]string{"header-custom raw", "header-custom H3", "salamander H3", "mKCP", "Hysteria2"}, server.name) {
			continue
		}
		t.Run(server.name, func(t *testing.T) {
			var link string
			if server.name == "Hysteria2" {
				link = startHysteria2Server(t, "")
			} else {
				link = server.start(t)
			}
			masked, err := url.Parse(link)
			if err != nil {
				t.Fatal(err)
			}
			first := startVlessServerTo(t, "", masked.Host)
			masked.Host = fmt.Sprintf("127.0.0.1:%d", freePort(t))
			targets, _ := json.Marshal(routing.Targets{
				Version: 1,
				Servers: []routing.TargetServer{
					{ID: "first", Link: fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp", testUUID, first)},
					{ID: "masked", Link: masked.String() + "&fm=" + url.QueryEscape(server.mask)},
				},
				Chains: []routing.TargetChain{{ID: "both", Hops: []string{"first", "masked"}}},
			})
			ev := captureEvents(t)
			unused := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp", testUUID, freePort(t))
			port := startEngineInProxyMode(t, "xray", unused, map[string]string{
				"disableIPv6": "1", "probeUrl": target.URL, "resolveExternalIp": "0",
				"routingTiers":   `[{"routes":[{"to":"both","match":["127.0.0.0/8"]}]}]`,
				"routingTargets": string(targets),
			}, nil)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
			fetchOnce(t, socksDialer(t, port), target.URL, len("through both"))
		})
	}
}

// Each XHTTP leg wears the mask its own settings name.
func TestSmoke_XraySplitDownloadMasks(t *testing.T) {
	target := echoBody(t, "split")
	for name, mask := range map[string]string{"sudoku": sudokuMask, "header-custom under proxy-protocol": proxiedHeaderMask} {
		t.Run(name, func(t *testing.T) {
			server := maskedServer{stream: `"network":"xhttp","xhttpSettings":{"path":"/m"}`, query: "type=xhttp&path=%2Fm&mode=stream-up&security=none", mask: mask}
			plain := server.start(t)
			entry, err := url.Parse(plain)
			if err != nil {
				t.Fatal(err)
			}
			download := func(mask string) string {
				return "&extra=" + url.QueryEscape(fmt.Sprintf(
					`{"downloadSettings":{"address":"127.0.0.1","port":%s,"network":"xhttp","xhttpSettings":{"path":"/m"}%s}}`, entry.Port(), mask))
			}
			upload := "&fm=" + url.QueryEscape(mask)
			// No leg runs QUIC, so the timeout Xray would refuse is left out.
			unusedQUIC := strings.TrimSuffix(mask, "}") + `,"quicParams":{"maxIdleTimeout":2}}`
			links := []string{
				plain + upload + download(`,"finalmask":`+mask),
				plain + upload + download(`,"finalmask":`+unusedQUIC),
				plain + upload + download(""),
				plain + download(`,"finalmask":`+mask),
			}
			for i, result := range pinger.Measure(pinger.Request{Links: links, Engine: "xray", ProbeURL: target.URL, TimeoutMs: 3000}) {
				if result.Alive != (i < 2) {
					t.Errorf("link %d: %+v", i, result)
				}
			}
		})
	}
}
