//go:build integration && !no_xray && !no_mihomo

package smoke

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
)

func xrayDocument(t *testing.T, items ...string) string {
	t.Helper()
	link, err := documentlink.Encode(documentlink.Xray, "", []byte("["+strings.Join(items, ",")+"]"))
	if err != nil {
		t.Fatal(err)
	}
	return link
}

func wireGuardDocument(private, public awgKey, host string, port int) string {
	return fmt.Sprintf(`{"protocol":"wireguard","settings":{"address":["10.66.0.2/32"],"secretKey":%q,"peers":[{"publicKey":%q,"endpoint":"%s:%d"}]}}`,
		private.base64(), public.base64(), host, port)
}

func assertDocumentAnswers(t *testing.T, url string, items ...string) {
	t.Helper()
	results := pinger.Measure(pinger.Request{Engine: "xray", Links: []string{xrayDocument(t, items...)}, ProbeURL: url, TimeoutMs: 5000})
	if len(results) != 1 || !results[0].Alive {
		t.Fatalf("no answer: %+v", results)
	}
}

// Only the relay knows exit.test, so an exit that answers was not looked up here.
func TestSmoke_XrayDocumentLeavesTheExitsNameToTheRelay(t *testing.T) {
	core.Initialize()
	relayPort, asked := startNamingRelay(t)
	relay := fmt.Sprintf(`{"protocol":"socks","settings":{"address":"127.0.0.1","port":%d}}`, relayPort)
	echo := echoBody(t, "through").URL
	cert, key, pin := managedSelfSignedCert(t, "exit.test")
	tls := fmt.Sprintf(`"security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":[%q],"key":[%q]}]}`, cert, key)
	pinned := fmt.Sprintf(`"security":"tls","tlsSettings":{"alpn":["h3"],"pinnedPeerCertSha256":%q}`, pin)
	clients := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
	vless := `{"protocol":"vless","settings":{"address":"exit.test","port":%d,"id":"` + testUUID + `","encryption":"none"},"streamSettings":{%s}}`
	for name, exit := range map[string]string{
		"mKCP": fmt.Sprintf(vless, startXrayManagedInbound(t, "vless", clients, `{"network":"kcp"}`), `"network":"kcp"`),
		"HTTP/3": fmt.Sprintf(vless, startXrayManagedInbound(t, "vless", clients, `{"network":"xhttp","xhttpSettings":{"path":"/only"},`+tls+`}`),
			`"network":"xhttp","xhttpSettings":{"path":"/only"},`+pinned),
		"Hysteria2": fmt.Sprintf(`{"protocol":"hysteria","settings":{"version":2,"address":"exit.test","port":%d},"streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"auth":"test"},%s}}`,
			startXrayManagedInbound(t, "hysteria", `{"version":2,"clients":[{"auth":"test"}]}`, `{"network":"hysteria","hysteriaSettings":{"version":2},`+tls+`}`), pinned),
	} {
		t.Run(name, func(t *testing.T) { assertDocumentAnswers(t, echo, exit, relay) })
	}
	t.Run("WireGuard", func(t *testing.T) {
		public, private, port := startWireGuardPeer(t, "through", "")
		exit := wireGuardDocument(private, public, "exit.test", port)
		assertDocumentAnswers(t, "http://"+awgServerAddr+"/", exit, relay)

		// A name with an address of a family the tunnel lacks loads all the same.
		ev := captureEvents(t)
		hosts := &dnsconfig.Config{Hosts: map[string][]string{"both.test": {awgServerAddr, "fd00::1"}}}
		socks := startEngineInProxyMode(t, "xray", xrayDocument(t, exit, relay), map[string]string{"resolveExternalIp": "0", "probeUrl": "http://" + awgServerAddr + "/"}, hosts)
		ev.waitFor(t, core.EngineConnected, 10*time.Second)
		for range 8 {
			fetchOnce(t, socksDialer(t, socks), "http://both.test/", len("through"))
		}
		stopEngine(t, "xray")
	})
	if hosts := asked(); !slices.Equal(hosts, []string{"exit.test"}) {
		t.Errorf("the relay was asked for %v", hosts)
	}
}

// WireGuard takes no name, so one behind it is looked up through its tunnel.
func TestSmoke_XrayDocumentLooksTheExitUpThroughWireGuard(t *testing.T) {
	core.Initialize()
	tunnel, public, private, port := startWireGuardNet(t, "", awgServerAddr, "1.1.1.1")
	names, err := tunnel.ListenUDP(&net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	resolver := &dns.Server{PacketConn: names, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		reply := new(dns.Msg).SetReply(query)
		if q := query.Question[0]; q.Name == "exit.test." && q.Qtype == dns.TypeA {
			reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}, A: net.ParseIP(awgServerAddr)}}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = resolver.ActivateAndServe() }()
	t.Cleanup(func() { _ = names.Close() })
	exitPort := startXrayManagedInbound(t, "vless", fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID), "{}")
	inside, err := tunnel.ListenTCP(&net.TCPAddr{IP: net.ParseIP(awgServerAddr), Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inside.Close() })
	go func() {
		for {
			conn, err := inside.Accept()
			if err != nil {
				return
			}
			go relayTo(conn, exitPort)
		}
	}()
	exit := fmt.Sprintf(`{"protocol":"vless","settings":{"address":"exit.test","port":443,"id":%q,"encryption":"none"}}`, testUUID)
	assertDocumentAnswers(t, echoBody(t, "through").URL, exit, wireGuardDocument(private, public, "127.0.0.1", port))
}

// Where the core dials for the engine, it is the one to look the server up.
func TestSmoke_XrayDocumentWireGuardHandsItsNameToTheManagedDial(t *testing.T) {
	core.Initialize()
	t.Cleanup(testsupport.EnableManagedSockets())
	public, private, port := startWireGuardPeer(t, "through", "")
	var mu sync.Mutex
	var dialed []string
	dialer, err := pinger.OpenXrayManagedDialer(xrayDocument(t, wireGuardDocument(private, public, "exit.test", port)), func(xrayconfig.ServerDialTarget) owntraffic.Dial {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", port))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Release()
	client := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: dialer.Dial, DisableKeepAlives: true}}
	resp, err := client.Get("http://" + awgServerAddr + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if want := fmt.Sprintf("exit.test:%d", port); !slices.Equal(dialed, []string{want}) {
		t.Errorf("dialed %v, want %s", dialed, want)
	}
}

func relayTo(conn net.Conn, port int) {
	defer conn.Close()
	server, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return
	}
	defer server.Close()
	go func() { _, _ = io.Copy(server, conn); _ = server.Close() }()
	_, _ = io.Copy(conn, server)
}

// startNamingRelay runs a SOCKS5 relay that finds every name on loopback, and
// tells the names it was asked for, each once.
func startNamingRelay(t *testing.T) (port int, asked func() []string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var mu sync.Mutex
	var names []string
	// destination reads the address and the port of a request or a datagram.
	destination := func(r io.Reader) (port int, err error) {
		kind := make([]byte, 1)
		if _, err := io.ReadFull(r, kind); err != nil {
			return 0, err
		}
		size := map[byte]int{1: net.IPv4len, 4: net.IPv6len}[kind[0]]
		if kind[0] == 3 {
			length := make([]byte, 1)
			if _, err := io.ReadFull(r, length); err != nil {
				return 0, err
			}
			size = int(length[0])
		}
		address := make([]byte, size+2)
		if _, err := io.ReadFull(r, address); err != nil {
			return 0, err
		}
		host := string(address[:size])
		if kind[0] != 3 {
			ip, _ := netip.AddrFromSlice(address[:size])
			host = ip.String()
		}
		mu.Lock()
		if !slices.Contains(names, host) {
			names = append(names, host)
		}
		mu.Unlock()
		return int(binary.BigEndian.Uint16(address[size:])), nil
	}
	serve := func(conn net.Conn) {
		defer conn.Close()
		greeting := make([]byte, 2)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			return
		}
		_, _ = io.CopyN(io.Discard, conn, int64(greeting[1]))
		_, _ = conn.Write([]byte{5, 0})
		request := make([]byte, 3)
		if _, err := io.ReadFull(conn, request); err != nil {
			return
		}
		if request[1] == 1 {
			port, err := destination(conn)
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
			relayTo(conn, port)
			return
		}
		client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		defer client.Close()
		server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		defer server.Close()
		bound := client.LocalAddr().(*net.UDPAddr).Port
		_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(bound >> 8), byte(bound)})
		go func() {
			packet := make([]byte, 65535)
			answering := false
			for {
				n, from, err := client.ReadFromUDP(packet)
				if err != nil {
					return
				}
				if !answering {
					answering = true
					go func() {
						answer := make([]byte, 65535)
						header := copy(answer, []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 0})
						for {
							n, err := server.Read(answer[header:])
							if err != nil {
								return
							}
							_, _ = client.WriteToUDP(answer[:header+n], from)
						}
					}()
				}
				rest := strings.NewReader(string(packet[3:n]))
				port, err := destination(rest)
				if err != nil {
					continue
				}
				_, _ = server.WriteToUDP(packet[n-rest.Len():n], &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			}
		}()
		_, _ = io.Copy(io.Discard, conn)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(names)
	}
}
