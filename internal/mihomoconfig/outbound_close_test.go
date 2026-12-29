//go:build !no_xray && !no_mihomo

package mihomoconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	xrayCore "github.com/xtls/xray-core/core"

	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
)

const closeTestUser = "6f1b1e1e-0000-4000-8000-000000000001"

// echoTunnel is the tunnel of a test server: it gives each flow its own bytes back.
type echoTunnel struct{}

func (echoTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) {
	defer conn.Close()
	_, _ = io.Copy(conn, conn)
}

func (echoTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	defer packet.Drop()
	_, _ = packet.WriteBack(packet.Data(), metadata.UDPAddr())
}

func (echoTunnel) NatTable() C.NatTable { return nil }

// countedSockets dials for an outbound and knows which of its sockets are open.
type countedSockets struct {
	mu           sync.Mutex
	opened, open int
}

func (s *countedSockets) add() func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opened++
	s.open++
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.open--
	})
}

func (s *countedSockets) counts() (opened, open int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opened, s.open
}

type countedConn struct {
	net.Conn
	closed func()
}

func (c countedConn) Close() error { c.closed(); return c.Conn.Close() }

type countedPacketConn struct {
	net.PacketConn
	closed func()
}

func (c countedPacketConn) Close() error { c.closed(); return c.PacketConn.Close() }

func (s *countedSockets) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := new(net.Dialer).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return countedConn{conn, s.add()}, nil
}

func (s *countedSockets) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return countedPacketConn{conn, s.add()}, nil
}

// Every kind that holds a connection to its server between flows ends it when
// the outbound is closed, whether a flow is still open or the last one ended.
// Mieru's tests are its own.
func TestOutbounds_LeaveNoSocketOpenOnceClosed(t *testing.T) {
	cert, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	listen := func(t *testing.T, build func(inbound.BaseOption) (C.InboundListener, error)) int {
		t.Helper()
		port, err := loopbackport.Retry(func(port int) error {
			server, err := build(inbound.BaseOption{NameStr: "server", Listen: "127.0.0.1", Port: strconv.Itoa(port)})
			if err != nil {
				return err
			}
			if err := server.Listen(echoTunnel{}); err != nil {
				return err
			}
			t.Cleanup(func() { _ = server.Close() })
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return port
	}
	tuicServer := func(o inbound.BaseOption) (C.InboundListener, error) {
		return inbound.NewTuic(&inbound.TuicOption{BaseOption: o, Certificate: cert, PrivateKey: key,
			Users: map[string]string{closeTestUser: "pw"}, ALPN: []string{"h3"}})
	}
	tuicV4Server := func(o inbound.BaseOption) (C.InboundListener, error) {
		return inbound.NewTuic(&inbound.TuicOption{BaseOption: o, Certificate: cert, PrivateKey: key,
			Token: []string{"pw"}, ALPN: []string{"h3"}})
	}
	anytlsServer := func(o inbound.BaseOption) (C.InboundListener, error) {
		return inbound.NewAnyTLS(&inbound.AnyTLSOption{BaseOption: o, Certificate: cert, PrivateKey: key,
			Users: map[string]string{"user": "pw"}})
	}
	hysteria2Server := func(o inbound.BaseOption) (C.InboundListener, error) {
		return inbound.NewHysteria2(&inbound.Hysteria2Option{BaseOption: o, Certificate: cert, PrivateKey: key,
			Users: map[string]string{"user": "pw"}, ALPN: []string{"h3"}})
	}
	vlessServer := func(o inbound.VlessOption) func(inbound.BaseOption) (C.InboundListener, error) {
		return func(base inbound.BaseOption) (C.InboundListener, error) {
			o := o
			o.BaseOption, o.Certificate, o.PrivateKey = base, cert, key
			o.Users = []inbound.VlessUser{{Username: "user", UUID: closeTestUser}}
			return inbound.NewVless(&o)
		}
	}
	xhttp3Server := func(o inbound.BaseOption) (C.InboundListener, error) {
		return &xrayXHTTP3{port: o.Port, cert: cert, key: key}, nil
	}
	vless := func(more map[string]any) map[string]any {
		settings := map[string]any{"type": "vless", "uuid": closeTestUser, "tls": true, "udp": true}
		maps.Copy(settings, more)
		return settings
	}
	mux := func(protocol string) map[string]any {
		return vless(map[string]any{"smux": map[string]any{"enabled": true, "protocol": protocol}})
	}
	xhttp := map[string]any{"path": "/x", "mode": "stream-up"}

	for name, kind := range map[string]struct {
		server   func(inbound.BaseOption) (C.InboundListener, error)
		settings map[string]any
	}{
		"tuic 5":            {tuicServer, map[string]any{"type": "tuic", "uuid": closeTestUser, "password": "pw"}},
		"tuic 5, quic":      {tuicServer, map[string]any{"type": "tuic", "uuid": closeTestUser, "password": "pw", "udp-relay-mode": "quic"}},
		"tuic 4":            {tuicV4Server, map[string]any{"type": "tuic", "token": "pw"}},
		"tuic 4, quic":      {tuicV4Server, map[string]any{"type": "tuic", "token": "pw", "udp-relay-mode": "quic"}},
		"tuic, multiplexed": {tuicServer, map[string]any{"type": "tuic", "uuid": closeTestUser, "password": "pw", "smux": map[string]any{"enabled": true}}},
		"hysteria2":         {hysteria2Server, map[string]any{"type": "hysteria2", "password": "pw"}},
		"anytls":            {anytlsServer, map[string]any{"type": "anytls", "password": "pw", "udp": true}},
		"vless, h2mux":      {vlessServer(inbound.VlessOption{}), mux("h2mux")},
		"vless, smux":       {vlessServer(inbound.VlessOption{}), mux("smux")},
		"vless, yamux":      {vlessServer(inbound.VlessOption{}), mux("yamux")},
		"vless, grpc": {vlessServer(inbound.VlessOption{GrpcServiceName: "g"}),
			vless(map[string]any{"network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "g"}})},
		"vless, xhttp": {vlessServer(inbound.VlessOption{XHTTPConfig: inbound.XHTTPConfig{Path: "/x"}}),
			vless(map[string]any{"network": "xhttp", "alpn": []string{"h2"}, "xhttp-opts": xhttp})},
		"vless, xhttp over h3": {xhttp3Server, vless(map[string]any{"network": "xhttp", "alpn": []string{"h3"}, "xhttp-opts": xhttp})},
	} {
		for _, network := range []C.NetWork{C.TCP, C.UDP} {
			for _, flowOpen := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/flow open %v", name, network, flowOpen), func(t *testing.T) {
					if kind.settings["type"] == "hysteria2" {
						skipWhereHysteria2ServerRaces(t)
					}
					settings := maps.Clone(kind.settings)
					maps.Copy(settings, map[string]any{"name": "p", "server": "127.0.0.1", "skip-cert-verify": true, "port": listen(t, kind.server)})
					sockets := &countedSockets{}
					proxy, err := parseAdapter(settings, sockets)
					if err != nil {
						t.Fatal(err)
					}
					flow := echoThrough(t, proxy, network)
					defer flow.Close()
					if !flowOpen {
						_ = flow.Close()
					}
					if opened, _ := sockets.counts(); opened == 0 {
						t.Fatal("the outbound opened no socket of the test's")
					}
					_ = proxy.Close()
					if settings["network"] == "xhttp" {
						// A connection of XHTTP's client stays for the flows on it.
						_ = flow.Close()
					}
					for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
						opened, open := sockets.counts()
						if open == 0 {
							return
						}
						if time.Now().After(deadline) {
							t.Fatalf("%d of %d sockets are open after the close", open, opened)
						}
					}
				})
			}
		}
	}
}

// echoThrough opens a flow that has carried a byte each way.
func echoThrough(t *testing.T, proxy C.Proxy, network C.NetWork) io.Closer {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	target := &C.Metadata{NetWork: network, DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 443}
	reply := make([]byte, 16)
	if network == C.UDP {
		flow, err := proxy.ListenPacketContext(ctx, target)
		if err != nil {
			t.Fatal(err)
		}
		_ = flow.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := flow.WriteTo([]byte("x"), target.UDPAddr()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := flow.ReadFrom(reply); err != nil {
			t.Fatal(err)
		}
		return flow
	}
	flow, err := proxy.DialContext(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	_ = flow.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := flow.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Read(reply); err != nil {
		t.Fatal(err)
	}
	return flow
}

// xrayXHTTP3 is Xray's server, since mihomo's takes no XHTTP over HTTP/3. It
// sends every flow to an echo.
type xrayXHTTP3 struct {
	C.InboundListener
	port, cert, key string
	close           []func()
}

func (x *xrayXHTTP3) Listen(C.Tunnel) error {
	echoPort, err := loopbackport.Pick()
	if err != nil {
		return err
	}
	tcp, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(echoPort)))
	if err != nil {
		return err
	}
	x.close = append(x.close, func() { _ = tcp.Close() })
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go echoTunnel{}.HandleTCPConn(conn, nil)
		}
	}()
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		x.Close()
		return err
	}
	x.close = append(x.close, func() { _ = udp.Close() })
	go func() {
		packet := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFrom(packet)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(packet[:n], from)
		}
	}()
	lines := func(pem string) string {
		quoted, _ := json.Marshal(strings.Split(strings.TrimSpace(pem), "\n"))
		return string(quoted)
	}
	server, err := xrayCore.StartInstance("json", fmt.Appendf(nil, `{"inbounds":[{"listen":"127.0.0.1","port":%s,"protocol":"vless",
		"settings":{"clients":[{"id":%q}],"decryption":"none"},
		"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/x"},
			"tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":%s,"key":%s}]}}}],
		"outbounds":[{"protocol":"freedom","settings":{"redirect":%q,"firewall":[{"action":"allow"}]}}]}`,
		x.port, closeTestUser, lines(x.cert), lines(x.key), tcp.Addr()))
	if err != nil {
		x.Close()
		return err
	}
	x.close = append(x.close, func() { _ = server.Close() })
	return nil
}

func (x *xrayXHTTP3) Close() error {
	for _, end := range x.close {
		end()
	}
	return nil
}
