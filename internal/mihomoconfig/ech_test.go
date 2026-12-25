//go:build !no_mihomo

package mihomoconfig

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// A server that asks for ECH and gives no key has the resolvers of the servers'
// names asked for it. Without one nothing is sent: the hello would hold the name.
func TestAHiddenNameNeedsItsKey(t *testing.T) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	list := echListOf(private.PublicKey().Bytes(), "outer.test")
	var answer atomic.Pointer[D.HTTPS]
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dns := &D.Server{PacketConn: socket, Handler: D.HandlerFunc(func(w D.ResponseWriter, query *D.Msg) {
		reply := new(D.Msg).SetReply(query)
		if record := answer.Load(); record != nil && query.Question[0].Name == "front.test." && query.Question[0].Qtype == D.TypeHTTPS {
			reply.Answer = []D.RR{record}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = dns.ActivateAndServe() }()
	t.Cleanup(func() { _ = dns.Shutdown() })
	restore, err := systemDNS.use(dnsconfig.Config{Servers: []string{"udp://" + socket.LocalAddr().String()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)

	certPEM, keyPEM, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	server, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{Config: list[2:], PrivateKey: private.Bytes()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	reached := make(chan tls.ConnectionState, 8)
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if n, _ := conn.Read(make([]byte, 1)); n > 0 || conn.(*tls.Conn).ConnectionState().ServerName != "" {
					reached <- conn.(*tls.Conn).ConnectionState()
				}
			}()
		}
	}()
	quic, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = quic.Close() })
	datagrams := make(chan int, 64)
	go func() {
		wire := make([]byte, 2048)
		for {
			n, _, err := quic.ReadFrom(wire)
			if err != nil {
				return
			}
			datagrams <- n
		}
	}()

	const ech = `"skip-cert-verify":true,"ech-opts":{"enable":true,"query-server-name":"front.test"}`
	entry := func(settings string, addr net.Addr) string {
		_, port, _ := net.SplitHostPort(addr.String())
		return stored(fmt.Sprintf(`{%s,"server":"127.0.0.1","port":%s,%s}`, settings, port, ech))
	}
	vless := entry(`"type":"vless",`+docUser+`,"tls":true,"servername":"inner.test"`, server.Addr())
	hysteria := entry(`"type":"hysteria2","password":"pw","sni":"inner.test"`, quic.LocalAddr())
	record := func(list []byte) *D.HTTPS {
		return &D.HTTPS{SVCB: D.SVCB{Hdr: D.RR_Header{Name: "front.test.", Rrtype: D.TypeHTTPS, Class: D.ClassINET}, Priority: 1, Target: ".",
			Value: []D.SVCBKeyValue{&D.SVCBECHConfig{ECH: list}}}}
	}
	dial := func(link string) {
		t.Helper()
		proxy, err := OpenProxy(link, "")
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		conn, err := proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "flow.test", DstPort: 443})
		if err == nil {
			_, _ = conn.Write([]byte("hello"))
			_ = conn.Close()
		}
	}
	for name, answered := range map[string]*D.HTTPS{"no record": nil, "an empty list": record(nil)} {
		answer.Store(answered)
		dial(vless)
		dial(hysteria)
		select {
		case state := <-reached:
			t.Errorf("%s: the server saw %q", name, state.ServerName)
		case n := <-datagrams:
			t.Errorf("%s: a datagram of %d bytes was sent", name, n)
		case <-time.After(300 * time.Millisecond):
		}
	}
	answer.Store(record(list))
	dial(vless)
	select {
	case state := <-reached:
		if !state.ECHAccepted || state.ServerName != "inner.test" {
			t.Errorf("with the key the server saw %q, ECH accepted: %t", state.ServerName, state.ECHAccepted)
		}
	case <-time.After(3 * time.Second):
		t.Error("with the key nothing reached the server")
	}
	dial(hysteria)
	select {
	case <-datagrams:
	case <-time.After(time.Second):
		t.Error("with the key Hysteria2 sent nothing")
	}
	if later, err := CheckLink(strings.Replace(vless, "#exit", "", 1), ""); err != nil || later {
		t.Errorf("verdict: %t, %v", later, err)
	}
}

// echListOf is an ECHConfigList of one X25519 key.
func echListOf(public []byte, name string) []byte {
	body := []byte{1, 0, 0x20}
	body = binary.BigEndian.AppendUint16(body, uint16(len(public)))
	body = append(body, public...)
	body = append(body, 0, 4, 0, 1, 0, 1, 0, byte(len(name)))
	body = append(append(body, name...), 0, 0)
	config := binary.BigEndian.AppendUint16([]byte{0xfe, 0x0d}, uint16(len(body)))
	config = append(config, body...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)
}
