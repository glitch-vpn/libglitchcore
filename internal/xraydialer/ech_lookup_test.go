//go:build !no_xray

package xraydialer

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	"github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"
)

const echTestID = "b831381d-6324-4d53-ad4f-8cda48b30811"

// echServer finishes the TLS handshake of a server that hides inner.test
// behind outer.test, and carries nothing after it.
type echServer struct {
	addr, pin string
	hellos    chan echHello
	config    *tls.Config

	mu   sync.Mutex
	keys []tls.EncryptedClientHelloKey
}

type echHello struct {
	accepted   bool
	name       string
	namesInner bool // inner.test could be read off the wire
}

type sentBytes struct {
	net.Conn
	sent bytes.Buffer
}

func (c *sentBytes) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.sent.Write(p[:n])
	return n, err
}

func startECHServer(t *testing.T) *echServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"inner.test", "outer.test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	pin := sha256.Sum256(der)
	server := &echServer{addr: listener.Addr().String(), pin: hex.EncodeToString(pin[:]), hellos: make(chan echHello, 64)}
	config := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2", "http/1.1"},
		GetEncryptedClientHelloKeys: func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
			server.mu.Lock()
			defer server.mu.Unlock()
			return slices.Clone(server.keys), nil
		},
	}
	server.config = config
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
				seen := &sentBytes{Conn: raw}
				conn := tls.Server(seen, config)
				_ = conn.Handshake()
				state := conn.ConnectionState()
				// A probe that closes leaves a connection with no hello.
				if seen.sent.Len() == 0 {
					return
				}
				select {
				case server.hellos <- echHello{state.ECHAccepted, state.ServerName, bytes.Contains(seen.sent.Bytes(), []byte("inner.test"))}:
				default:
				}
			}()
		}
	}()
	return server
}

// rotate gives the server a new key and returns the config list for it.
func (s *echServer) rotate(t *testing.T) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// One ECHConfig with X25519, HKDF-SHA256 and AES-128-GCM.
	const name = "outer.test"
	config := append([]byte{0xfe, 0x0d, 0, 0, 1, 0, 32, 0, 32}, key.PublicKey().Bytes()...)
	config = append(config, 0, 4, 0, 1, 0, 1, 0, byte(len(name)))
	config = append(append(config, name...), 0, 0)
	binary.BigEndian.PutUint16(config[2:], uint16(len(config)-4))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = []tls.EncryptedClientHelloKey{{Config: config, PrivateKey: key.Bytes()}}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)
}

func (s *echServer) next(t *testing.T) echHello {
	t.Helper()
	select {
	case hello := <-s.hellos:
		return hello
	case <-time.After(6 * time.Second):
		t.Fatal("nothing reached the server")
		return echHello{}
	}
}

func (s *echServer) requireAccepted(t *testing.T) {
	t.Helper()
	if hello := s.next(t); !hello.accepted || hello.name != "inner.test" || hello.namesInner {
		t.Fatalf("hello = %+v, want the hidden name accepted", hello)
	}
}

func (s *echServer) vless(query string) string {
	return "vless://" + echTestID + "@" + s.addr + "?security=tls&sni=inner.test&pcs=" + s.pin + query
}

// sendThroughProbe builds link as a ping does and writes to one flow.
func sendThroughProbe(t *testing.T, link, fingerprint string) (closeProbe func()) {
	t.Helper()
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		t.Fatal(err)
	}
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	instance.StripLogApp(built)
	inst, err := NewProbe(built, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	closeProbe = sync.OnceFunc(func() { _ = Close(inst) })
	t.Cleanup(closeProbe)
	conn, err := DialTCP(t.Context(), inst, "", "flow.test:443")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() { _, _ = conn.Write([]byte("hello")) }()
	return closeProbe
}

func TestEveryFingerprintCarriesECH(t *testing.T) {
	server := startECHServer(t)
	list := "&ech=" + url.QueryEscape(base64.StdEncoding.EncodeToString(server.rotate(t)))
	fingerprints := []string{""}
	for _, names := range []map[string]struct{}{nameSet(xrayTLS.PresetFingerprints), nameSet(xrayTLS.ModernFingerprints), nameSet(xrayTLS.OtherFingerprints)} {
		fingerprints = append(fingerprints, slices.Sorted(maps.Keys(names))...)
	}
	for _, fingerprint := range fingerprints {
		t.Run("link "+fingerprint, func(t *testing.T) {
			closeProbe := sendThroughProbe(t, server.vless(list+"&fp="+fingerprint), "")
			server.requireAccepted(t)
			closeProbe()
		})
	}
	for _, transport := range []string{"tcp", "ws", "grpc", "httpupgrade", "xhttp"} {
		t.Run("setting over "+transport, func(t *testing.T) {
			closeProbe := sendThroughProbe(t, server.vless(list+"&type="+transport), "safari")
			server.requireAccepted(t)
			closeProbe()
		})
	}
	t.Run("download", func(t *testing.T) {
		server := startECHServer(t)
		host, port, _ := net.SplitHostPort(server.addr)
		extra := fmt.Sprintf(`{"downloadSettings":{"address":%q,"port":%s,"network":"xhttp","security":"tls","xhttpSettings":{"path":"/"},
			"tlsSettings":{"serverName":"inner.test","fingerprint":"ios","pinnedPeerCertSha256":%q,"echConfigList":%q}}}`,
			host, port, server.pin, base64.StdEncoding.EncodeToString(server.rotate(t)))
		// The upload's own server is closed.
		link := "vless://" + echTestID + "@127.0.0.1:1?security=tls&sni=up.test&type=xhttp&mode=stream-up&extra=" + url.QueryEscape(extra)
		sendThroughProbe(t, link, "")
		server.requireAccepted(t)
	})
}

func nameSet[T any](byName map[string]T) map[string]struct{} {
	names := make(map[string]struct{}, len(byName))
	for name := range byName {
		names[name] = struct{}{}
	}
	return names
}

// echRecords is a DNS server that knows one ECH config list.
type echRecords struct {
	mu    sync.Mutex
	list  []byte
	ttl   uint32
	asked []dns.Question
}

func (r *echRecords) publish(list []byte, ttl uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list, r.ttl = list, ttl
}

func (r *echRecords) questions() []dns.Question {
	r.mu.Lock()
	defer r.mu.Unlock()
	asked := r.asked
	r.asked = nil
	return asked
}

func (r *echRecords) answer(query *dns.Msg) *dns.Msg {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, query.Question...)
	reply := new(dns.Msg).SetReply(query)
	if r.list != nil {
		reply.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: r.ttl},
			Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{&dns.SVCBAlpn{Alpn: []string{"h2"}}, &dns.SVCBECHConfig{ECH: r.list}},
		}}}
	}
	return reply
}

func (r *echRecords) serveUDP(t *testing.T) (server string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	resolver := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) { _ = w.WriteMsg(r.answer(query)) })}
	go func() { _ = resolver.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return "udp://" + conn.LocalAddr().String()
}

func (r *echRecords) serveHTTP(t *testing.T) (server string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	resolver := &http.Server{Protocols: &protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		query := new(dns.Msg)
		if request.URL.Path != "/dns-query" || query.Unpack(body) != nil {
			http.NotFound(w, request)
			return
		}
		reply, _ := r.answer(query).Pack()
		_, _ = w.Write(reply)
	})}
	go func() { _ = resolver.Serve(listener) }()
	t.Cleanup(func() { _ = resolver.Close() })
	return "h2c://" + listener.Addr().String() + "/dns-query"
}

var frontQuestion = []dns.Question{{Name: "front.test.", Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET}}

func TestECHKeyIsAskedOfTheServerTheLinkNames(t *testing.T) {
	for name, link := range map[string]func(*echServer) string{
		"VLESS": func(s *echServer) string { return s.vless("") },
		"VMess": func(s *echServer) string { return strings.Replace(s.vless(""), "vless", "vmess", 1) },
		"Trojan": func(s *echServer) string {
			return "trojan://pw@" + s.addr + "?sni=inner.test&pcs=" + s.pin
		},
		"WebSocket":   func(s *echServer) string { return s.vless("&type=ws") },
		"gRPC":        func(s *echServer) string { return s.vless("&type=grpc") },
		"HTTPUpgrade": func(s *echServer) string { return s.vless("&type=httpupgrade") },
		"XHTTP":       func(s *echServer) string { return s.vless("&type=xhttp&mode=stream-one") },
	} {
		t.Run(name, func(t *testing.T) {
			// One of its own: a dial of the case before can still arrive.
			server := startECHServer(t)
			records := &echRecords{}
			records.publish(server.rotate(t), 300)
			for _, resolver := range []string{records.serveUDP(t), records.serveHTTP(t)} {
				// As written, and with the plus sign left as it is.
				for _, plus := range []string{"%2B", "+"} {
					closeProbe := sendThroughProbe(t, link(server)+"&ech=front.test"+plus+url.QueryEscape(resolver), "")
					server.requireAccepted(t)
					closeProbe()
					if asked := records.questions(); !slices.Equal(asked, frontQuestion) {
						t.Errorf("%s was asked %v, want one question for the key", resolver, asked)
					}
				}
			}
		})
	}
}

func TestECHKeyIsAskedAgainOnceItsRecordRunsOut(t *testing.T) {
	server := startECHServer(t)
	records := &echRecords{}
	link := server.vless("&ech=" + url.QueryEscape("front.test+"+records.serveUDP(t)))
	records.publish(server.rotate(t), 1)
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		t.Fatal(err)
	}
	inst := startRoutedSession(t, res, nil, nil)
	flow := func() {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		defer startTestDispatch(t, ctx, inst, "tcp:flow.test:443", "hello")()
		server.requireAccepted(t)
	}
	flow()
	records.publish(server.rotate(t), 0)
	time.Sleep(1100 * time.Millisecond)
	flow()
	records.publish(server.rotate(t), 300)
	flow()
	if asked := records.questions(); len(asked) != 3 {
		t.Errorf("the resolver was asked %d times, want once a record", len(asked))
	}
}

func TestWithoutItsKeyAHiddenNameIsNotSent(t *testing.T) {
	stale := &echRecords{}
	stale.publish((&echServer{}).rotate(t), 300)
	missing := (&echRecords{}).serveUDP(t)
	for name, resolver := range map[string]string{"no key": missing, "another key": stale.serveUDP(t), "nobody there": "h2c://127.0.0.1:1/dns-query"} {
		for _, transport := range []string{"tcp", "ws", "grpc", "xhttp"} {
			t.Run(name+" over "+transport, func(t *testing.T) {
				t.Parallel()
				server := startECHServer(t)
				server.rotate(t)
				sendThroughProbe(t, server.vless("&type="+transport+"&ech="+url.QueryEscape("front.test+"+resolver)), "")
				for window := time.After(time.Second); ; {
					select {
					case hello := <-server.hellos:
						if hello.accepted || hello.namesInner {
							t.Errorf("hello = %+v", hello)
						}
						continue
					case <-window:
					}
					return
				}
			})
		}
	}
}

func TestECHLookupEndsWithTheInstanceThatWantsIt(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	server := startECHServer(t)
	lookup := "&ech=" + url.QueryEscape("front.test+h2c://"+silent.Addr().String()+"/dns-query")
	for _, transport := range []string{"tcp", "xhttp"} {
		t.Run(transport, func(t *testing.T) {
			closeProbe := sendThroughProbe(t, server.vless("&type="+transport+lookup), "")
			conn := <-accepted
			defer conn.Close()
			// A second instance waits for the same answer.
			closeWaiting := sendThroughProbe(t, server.vless("&type="+transport+lookup), "")
			time.Sleep(100 * time.Millisecond)
			start := time.Now()
			closeWaiting()
			closeProbe()
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.Copy(io.Discard, conn); err != nil {
				t.Errorf("the lookup's connection outlived its instance: %v", err)
			}
			if took := time.Since(start); took > time.Second {
				t.Errorf("closing took %v", took)
			}
		})
	}
}

// The lookup takes the server's own way out: the interface its route names now,
// and the address the route finds for the resolver.
func TestECHLookupIsBoundAsItsServerIs(t *testing.T) {
	opened := recordSockets(t)
	route := func(_ context.Context, destination xrayNet.Destination) (xrayNet.Destination, string, error) {
		if destination.Address.Family().IsDomain() && destination.Address.Domain() == "dns.test" {
			destination.Address = xrayNet.ParseAddress("198.51.100.53")
		}
		return destination, "Wi-Fi", nil
	}
	for name, want := range map[string]openedSocket{
		"udp://dns.test":             {"udp", "198.51.100.53:53", "Wi-Fi"},
		"https://dns.test/dns-query": {"tcp", "198.51.100.53:443", "Wi-Fi"},
	} {
		t.Run(name, func(t *testing.T) {
			// WebSocket asks for the key before it opens the socket to its server.
			res, err := xrayconfig.BuildConfigResolvingAtDial("vless://" + echTestID + "@203.0.113.7:443?security=tls&sni=inner.test&type=ws&ech=" + url.QueryEscape("front.test+"+name))
			if err != nil {
				t.Fatal(err)
			}
			inst := startRoutedSession(t, res, route, nil)
			opened()
			requireSockets(t, inst, "tcp", opened, []openedSocket{want, {"tcp", "203.0.113.7:443", "Wi-Fi"}})
		})
	}
}

// silentResolver takes connections and never answers.
func silentResolver(t *testing.T) (server string, accepted <-chan net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	conns := make(chan net.Conn, 64)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conns <- conn
		}
	}()
	return "h2c://" + listener.Addr().String() + "/dns-query", conns
}

// Xray builds every XHTTP client in the process under one lock.
func TestAnXHTTPServerDoesNotWaitForTheKeyOfAnother(t *testing.T) {
	silent, accepted := silentResolver(t)
	server := startECHServer(t)
	list := base64.StdEncoding.EncodeToString(server.rotate(t))
	host, port, _ := net.SplitHostPort(server.addr)
	asDownload := url.QueryEscape(fmt.Sprintf(`{"downloadSettings":{"address":%q,"port":%s,"network":"xhttp","security":"tls","xhttpSettings":{"path":"/"},
		"tlsSettings":{"serverName":"inner.test","echConfigList":"front.test+%s"}}}`, host, port, silent))
	for name, waiting := range map[string]string{
		"its own":        server.vless("&type=xhttp&ech=" + url.QueryEscape("front.test+"+silent)),
		"its download's": server.vless("&type=xhttp&mode=stream-up&extra=" + asDownload),
	} {
		t.Run(name, func(t *testing.T) {
			closeWaiting := sendThroughProbe(t, waiting, "")
			defer (<-accepted).Close()
			for len(server.hellos) > 0 {
				<-server.hellos
			}
			start := time.Now()
			sendThroughProbe(t, server.vless("&type=xhttp&mode=stream-one&ech="+url.QueryEscape(list)), "")
			server.requireAccepted(t)
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("the other server was reached after %v", took)
			}
			closeWaiting()
		})
	}
}

// A connection that stands needs no new key, so its flows wait a second at most
// for one, each time the last runs out.
func TestXHTTPKeepsItsKeyWhileANewOneIsAsked(t *testing.T) {
	server := startECHServer(t)
	records := &echRecords{}
	records.publish(server.rotate(t), 0)
	resolver := records.serveUDP(t)
	res, err := xrayconfig.BuildConfigResolvingAtDial(server.vless("&type=xhttp&mode=stream-one&ech=" + url.QueryEscape("front.test+"+resolver)))
	if err != nil {
		t.Fatal(err)
	}
	inst := startRoutedSession(t, res, nil, nil)
	flow := func() {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		defer startTestDispatch(t, ctx, inst, "tcp:flow.test:443", "hello")()
		server.requireAccepted(t)
	}
	flow()
	records.mu.Lock() // the resolver no longer answers
	defer records.mu.Unlock()
	start := time.Now()
	flow()
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the next flow took %v", took)
	}
}

// A server goes on taking the key a session has when the resolver that gave it
// is silent or has none any more.
func TestARunningSessionOutlivesItsECHResolver(t *testing.T) {
	for _, transport := range []string{"tcp", "ws", "grpc", "httpupgrade", "xhttp"} {
		for _, silent := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s silent=%t", transport, silent), func(t *testing.T) {
				var slack time.Duration
				server := startECHServer(t)
				records := &echRecords{}
				records.publish(server.rotate(t), 0)
				resolver := records.serveUDP(t)
				res, err := xrayconfig.BuildConfigResolvingAtDial(server.vless("&type=" + transport + "&ech=" + url.QueryEscape("front.test+"+resolver)))
				if err != nil {
					t.Fatal(err)
				}
				built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, "")
				if err != nil {
					t.Fatal(err)
				}
				instance.StripLogApp(built)
				sockets, err := BindSessionSockets(built, &xrayconfig.BuildResult{TrafficTags: res.OutboundTags}, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(sockets.Close)
				inst, err := NewSession(t.Context(), built)
				if err != nil {
					t.Fatal(err)
				}
				defer EndSession(inst)
				defer func() { _ = Close(inst) }()
				if err := inst.Start(); err != nil {
					t.Fatal(err)
				}
				if transport == "grpc" { // backs off from a server that hangs up, as this one does
					slack = 2 * time.Second
				}
				flow := func(within time.Duration) {
					t.Helper()
					start := time.Now()
					conn, err := DialTCP(t.Context(), inst, "", "flow.test:443")
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					go func() { _, _ = conn.Write([]byte("hello")) }()
					server.requireAccepted(t)
					if took := time.Since(start); took > within+slack {
						t.Errorf("a flow took %v", took)
					}
				}
				flow(time.Second)
				if records.publish(nil, 0); silent {
					records.mu.Lock()
					defer records.mu.Unlock()
				}
				flow(2 * time.Second)
				flow(2 * time.Second)
				sockets.Reset()
				flow(2 * time.Second)
			})
		}
	}
}

func TestAPingAsksForItself(t *testing.T) {
	server := startECHServer(t)
	records := &echRecords{}
	records.publish((&echServer{}).rotate(t), 1<<32-1) // a key the server does not have
	link := server.vless("&ech=" + url.QueryEscape("front.test+"+records.serveUDP(t)))
	closeProbe := sendThroughProbe(t, link, "")
	server.next(t)
	records.publish(server.rotate(t), 300)
	sendThroughProbe(t, link, "")
	// The first tries again when it is turned away.
	for !server.next(t).accepted {
	}
	closeProbe()
}

// Xray holds one lock for every server of a transport that keeps clients while it
// reads this answer.
func TestNothingIsAskedUnderATransportsLock(t *testing.T) {
	records := &echRecords{}
	records.publish([]byte("list"), 300)
	question := newECHQuestion(records.serveUDP(t), "front.test")
	s := newInstanceSockets()
	defer s.Close()
	conn := (&managedSystemDialer{}).answerECHLookup(instanceSocketDial{sockets: s, echServer: question.server, keepsClient: true}, nil)
	defer conn.Close()
	query, err := new(dns.Msg).SetQuestion(question.name, dns.TypeHTTPS).Pack()
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("with no key at hand the lookup read %v", err)
	}
	if asked := records.questions(); len(asked) != 0 {
		t.Errorf("asked %v", asked)
	}
}

// The ping that began the asking may end first: the others still wait for it.
func TestAnAskingOfARunOutlivesItsPing(t *testing.T) {
	silent, accepted := silentResolver(t)
	run, end := ShareECHKeys(t.Context())
	defer end()
	ping := newInstanceSockets()
	ping.run = run.Value(echRun{}).(*InstanceSockets)
	flow := make(chan error, 1)
	go func() {
		_, err := instanceSocketDial{sockets: ping}.usableECHList(t.Context(), newECHQuestion(silent, "front.test"), nil)
		flow <- err
	}()
	asking := <-accepted
	defer asking.Close()
	requireRead := func(want error) {
		t.Helper()
		_ = asking.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := io.Copy(io.Discard, asking); !errors.Is(err, want) {
			t.Errorf("the asking's connection: %v, want %v", err, want)
		}
	}
	ping.Close()
	select {
	case err := <-flow:
		if err == nil {
			t.Error("a key came from a silent server")
		}
	case <-time.After(time.Second):
		t.Error("the ping waits past its end")
	}
	requireRead(os.ErrDeadlineExceeded)
	end()
	requireRead(nil)
}

type lines chan string

func (l lines) Write(p []byte) (int, error) {
	select {
	case l <- string(p):
	default:
	}
	return len(p), nil
}

func TestAFailedECHLookupSaysWhy(t *testing.T) {
	said := make(lines, 64)
	previous := log.Writer()
	log.SetOutput(said)
	t.Cleanup(func() { log.SetOutput(previous) })
	server := startECHServer(t)
	records := &echRecords{}
	for _, transport := range []string{"tcp", "xhttp"} {
		link := server.vless("&type=" + transport + "&ech=" + url.QueryEscape("front.test+"+records.serveUDP(t)))
		sendThroughProbe(t, link, "")
		for timeout := time.After(5 * time.Second); ; {
			select {
			case line := <-said:
				if !strings.Contains(line, "no ECH config list") {
					continue
				}
				if !strings.Contains(line, "127.0.0.1") || strings.Contains(line, "front.test") {
					t.Errorf("the log says %q", line)
				}
			case <-timeout:
				t.Errorf("over %s the log does not say why", transport)
			}
			break
		}
	}
}
