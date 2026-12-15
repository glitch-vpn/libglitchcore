//go:build !no_xray

package pinger

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xrayCore "github.com/xtls/xray-core/core"
)

const xhttpTestID = "b831381d-6324-4d53-ad4f-8cda48b30811"

// A probe over XHTTP that has returned leaves no HTTP/2 connection to the
// server: xray keeps its HTTP client in a process-wide map, and an idle
// connection stays in that client for minutes.
func TestProbeClosesTheHTTP2ConnectionsOfAnXHTTPServer(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	serverSecurity, linkQuery := pinnedTLS(t, "h2")
	frontPort, open := countOpenConnections(t, startXHTTPServer(t, serverSecurity))

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=xhttp&path=/x&mode=packet-up&%s", xhttpTestID, frontPort, linkQuery)
	results := Measure(Request{Engine: "xray", Links: []string{link}, ProbeURL: target.URL, TimeoutMs: 5000})
	if len(results) != 1 || !results[0].Alive {
		t.Fatalf("probe = %+v", results)
	}
	waitForNoOpenConnections(t, open)
}

// An HTTP/1.1 upload connection that xray parks in a pool, and a TLS handshake
// a peer never answers, are both closed with the probe that opened them.
func TestProbeClosesTheHTTP1UploadConnectionsOfAnXHTTPServer(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	serverSecurity, linkQuery := pinnedTLS(t, "http/1.1")
	frontPort, open := countOpenConnections(t, startXHTTPServer(t, serverSecurity))

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=xhttp&path=/x&mode=packet-up&%s", xhttpTestID, frontPort, linkQuery)
	results := Measure(Request{Engine: "xray", Links: []string{link}, ProbeURL: target.URL, TimeoutMs: 5000})
	if len(results) != 1 || !results[0].Alive {
		t.Fatalf("probe = %+v", results)
	}
	waitForNoOpenConnections(t, open)
}

func TestProbeClosesTheCleartextHTTP1ConnectionsOfAnXHTTPServer(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	frontPort, open := countOpenConnections(t, startXHTTPServer(t, `"security":"none"`))

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=xhttp&path=/x&mode=packet-up&security=none", xhttpTestID, frontPort)
	results := Measure(Request{Engine: "xray", Links: []string{link}, ProbeURL: target.URL, TimeoutMs: 5000})
	if len(results) != 1 || !results[0].Alive {
		t.Fatalf("probe = %+v", results)
	}
	waitForNoOpenConnections(t, open)
}

func TestProbeClosesAnXHTTPTLSHandshakeThePeerNeverAnswers(t *testing.T) {
	t.Parallel()
	dials, closed, port := acceptAndHold(t)
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=xhttp&path=/x&mode=packet-up&security=tls&alpn=h2&sni=entry.test&pcs=%s",
		xhttpTestID, port, strings.Repeat("ab", 32))
	results := Measure(Request{Engine: "xray", Links: []string{link}, ProbeURL: "http://127.0.0.1:1/", TimeoutMs: 1000})
	if len(results) != 1 || results[0].Alive {
		t.Fatalf("probe = %+v", results)
	}
	if dials.Load() == 0 {
		t.Fatal("the probe never dialed the server")
	}
	deadline := time.Now().Add(2 * time.Second)
	for dials.Load() != closed.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if left := dials.Load() - closed.Load(); left != 0 {
		t.Fatalf("%d connections to the silent server still open after the probe", left)
	}
}

func waitForNoOpenConnections(t *testing.T, open *atomic.Int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Fatalf("%d connections to the server still open after the probe", n)
	}
}

func TestProbeStopsDialingAHeldXHTTPQUICServer(t *testing.T) {
	t.Parallel()
	packets, port := countUDP(t)
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=tls&type=xhttp&alpn=h3&path=/x", xhttpTestID, port)
	results := Measure(Request{
		Engine:    "xray",
		Links:     []string{link},
		ProbeURL:  "http://127.0.0.1:1/",
		TimeoutMs: 1000,
	})
	if len(results) != 1 || results[0].Engine != "xray" {
		t.Fatalf("probe = %+v", results)
	}
	if packets.Load() == 0 {
		t.Fatal("the probe never sent a QUIC packet")
	}
	// A black-holed QUIC dial keeps sending for several seconds after the probe
	// has returned. Past the close, it must be quiet.
	if extra := dialsDuring(packets, 500*time.Millisecond, 2*time.Second); extra != 0 {
		t.Fatalf("sent %d more QUIC packets after the probe", extra)
	}
}

// An xray XHTTP server on loopback. A test that starts one is not parallel:
// building any xray instance writes the process-wide system dialer that the
// probes of the parallel tests read, and a test that is not parallel runs
// before those resume.
func startXHTTPServer(t *testing.T, security string) int {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	wire := fmt.Sprintf(`{"log":{"logLevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
		"settings":{"clients":[{"id":%q}],"decryption":"none"},
		"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"packet-up"},%s}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}`, port, xhttpTestID, security)
	server, err := xrayCore.StartInstance("json", []byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return port
}

// pinnedTLS gives the server a self-signed certificate and the link its pin.
func pinnedTLS(t *testing.T, alpn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "entry.test"},
		DNSNames:     []string{"entry.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	sum := sha256.Sum256(der)
	server := fmt.Sprintf(`"security":"tls","tlsSettings":{"alpn":[%q],"certificates":[{"certificate":[%q],"key":[%q]}]}`, alpn, certPEM, keyPEM)
	return server, fmt.Sprintf("security=tls&alpn=%s&sni=entry.test&pcs=%s", url.QueryEscape(alpn), hex.EncodeToString(sum[:]))
}

// countOpenConnections forwards to the server and counts the connections
// that are open.
func countOpenConnections(t *testing.T, serverPort int) (int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var open atomic.Int32
	go func() {
		for {
			front, err := ln.Accept()
			if err != nil {
				return
			}
			back, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", serverPort))
			if err != nil {
				_ = front.Close()
				continue
			}
			open.Add(1)
			go func() {
				_, _ = io.Copy(back, front)
				_ = back.Close()
			}()
			go func() {
				_, _ = io.Copy(front, back)
				_ = front.Close()
				open.Add(-1)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &open
}

func countUDP(t *testing.T) (*atomic.Int32, int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var packets atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			packets.Add(1)
		}
	}()
	return &packets, pc.LocalAddr().(*net.UDPAddr).Port
}
