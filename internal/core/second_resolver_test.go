package core

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

func TestDNSExchangeEndsWithItsCaller(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		_, _, _ = silent.ReadFrom(make([]byte, 512))
		cancel()
	}()
	began := time.Now()
	client := dns.Client{Net: "udp4", Dialer: &net.Dialer{}, Timeout: 10 * time.Second}
	if _, err := exchangeDNS(ctx, &client, silent.LocalAddr().String(), new(dns.Msg).SetQuestion("panel.test.", dns.TypeA)); err == nil {
		t.Fatal("a silent server answered")
	}
	if passed := time.Since(began); passed > time.Second {
		t.Fatalf("the exchange held on for %s", passed)
	}
}

// aDNSOverHTTPSServer answers every question with 203.0.113.7, by names that
// begin with "no" denied, and counts the connections made to it.
func aDNSOverHTTPSServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		question, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodGet { // mihomo's own client
			question, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		}
		query := new(dns.Msg)
		if err := query.Unpack(question); err != nil || r.Method == http.MethodPost && (r.ProtoMajor != 2 || r.Header.Get("User-Agent") != "") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		answer := new(dns.Msg).SetReply(query)
		if strings.HasPrefix(query.Question[0].Name, "no") {
			answer.Rcode = dns.RcodeNameError
		} else if query.Question[0].Qtype == dns.TypeA {
			answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.7")}}
		}
		packed, _ := answer.Pack()
		_, _ = w.Write(packed)
	}))
	server.EnableHTTP2 = true
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, &connections
}

func TestSecondResolver_OneConnectionForAPool(t *testing.T) {
	if _, err := outsideDialer(); err != nil {
		t.Skipf("no default route on this machine: %v", err)
	}
	server, connections := aDNSOverHTTPSServer(t)
	shared := outsideHTTPS
	outsideHTTPS = shared.Clone()
	outsideHTTPS.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig
	t.Cleanup(func() {
		outsideHTTPS.CloseIdleConnections()
		outsideHTTPS = shared
	})
	chosen := dnsconfig.Config{Servers: []string{server.URL + "/dns-query"}}
	var pool sync.WaitGroup
	for range 20 {
		pool.Go(func() {
			if ip, err := askSecondResolver(t.Context(), "server.test", chosen); err != nil || ip.String() != "203.0.113.7" {
				t.Errorf("server.test = %v, %v", ip, err)
			}
		})
	}
	pool.Wait()
	if _, err := askSecondResolver(t.Context(), "no.test", chosen); !errors.Is(err, errNameDenied) {
		t.Errorf("no.test: %v", err)
	}
	if made := connections.Load(); made != 1 {
		t.Errorf("%d connections", made)
	}
}

func TestSecondResolver_WhoIsNotAsked(t *testing.T) {
	ask := func(chosen string) error {
		ip, err := askSecondResolver(t.Context(), "server.test", dnsconfig.Config{Servers: []string{chosen}})
		if ip != nil {
			t.Errorf("%s gave %v", chosen, ip)
		}
		return err
	}
	for _, chosen := range []string{"http://127.0.0.1/dns-query", "https://localhost/dns-query", "localhost:53", "quic://127.0.0.1", "system"} {
		if err := ask(chosen); !errors.Is(err, errResolverUnfit) {
			t.Errorf("%s: %v", chosen, err)
		}
	}
	if _, err := outsideDialer(); err != nil {
		t.Skipf("no default route on this machine: %v", err)
	}
	var unsigned *tls.CertificateVerificationError
	server, _ := aDNSOverHTTPSServer(t)
	if err := ask(server.URL); !errors.As(err, &unsigned) {
		t.Errorf("a certificate nobody signed: %v", err)
	}
}

func TestSecondResolver_APlainOneAtAPort(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		answer := new(dns.Msg).SetReply(query)
		answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.7")}}
		_ = w.WriteMsg(answer)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer conn.Close()
	if _, err := outsideDialer(); err != nil {
		t.Skipf("no default route on this machine: %v", err)
	}
	ip, err := askSecondResolver(t.Context(), "server.test", dnsconfig.Config{Servers: []string{conn.LocalAddr().String()}})
	if err != nil || ip.String() != "203.0.113.7" {
		t.Errorf("server.test = %v, %v", ip, err)
	}
}
