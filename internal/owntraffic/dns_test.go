package owntraffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestEncryptedDNSDialsLiteralWithOriginalTLSName(t *testing.T) {
	makeReply := func(query *dns.Msg) *dns.Msg {
		t.Helper()
		if len(query.Question) != 1 || query.Question[0].Name != "origin.test." || query.Question[0].Qtype != dns.TypeAAAA {
			t.Errorf("DNS question = %v", query.Question)
		}
		resp := new(dns.Msg).SetReply(query)
		resp.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: "origin.test.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 9}, AAAA: testIP1.AsSlice()}}
		return resp
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "resolver.example.com" || r.URL.Path != "/dns-query" || r.Method != http.MethodPost {
			t.Error("DoH changed TLS identity or DNS request")
		}
		body, _ := io.ReadAll(r.Body)
		query := new(dns.Msg)
		if query.Unpack(body) != nil {
			t.Error("invalid DNS wire request")
			return
		}
		wire, _ := makeReply(query).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	config := &tls.Config{RootCAs: pool}

	for _, transport := range []string{"doh", "dot"} {
		t.Run(transport, func(t *testing.T) {
			const address = "127.0.0.1:853"
			dial := func(ctx context.Context, network, target string) (net.Conn, error) {
				if target != address {
					t.Errorf("DNS dial = %q", target)
				}
				if transport == "doh" {
					return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
				}
				client, remote := net.Pipe()
				go func() {
					defer remote.Close()
					secured := tls.Server(remote, server.TLS)
					conn := &dns.Conn{Conn: secured}
					request, err := conn.ReadMsg()
					if err != nil {
						return
					}
					if secured.ConnectionState().ServerName != "resolver.example.com" {
						t.Error("DoT changed TLS identity")
					}
					_ = conn.WriteMsg(makeReply(request))
				}()
				return client, nil
			}
			resolver := DNS{Transport: transport, Address: address, TLSName: "resolver.example.com"}
			query, err := resolver.resolver(dial, true, config)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			answer, err := query(ctx, "origin.test", IPv6)
			if err != nil || len(answer.Addresses) != 1 || answer.Addresses[0] != testIP1 || !answer.TTLKnown || answer.TTL != 9*time.Second {
				t.Fatalf("answer = %+v, %v", answer, err)
			}
			resolver.TLSName = "wrong.test"
			query, err = resolver.resolver(dial, true, config)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := query(ctx, "origin.test", IPv6); err != Identity {
				t.Fatalf("wrong resolver identity = %v", err)
			}
		})
	}
}

func TestVerifyPathNeedsAWorkingAuthenticatedCarrier(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	d := DNS{Transport: "doh", Address: "[3000::12]:443", TLSName: "resolver.example.com"}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	config := &tls.Config{RootCAs: pool}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != d.Address {
			t.Errorf("proof socket = %s %s", network, addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	if err := d.verifyPath(ctx, dial, config); err != nil {
		t.Fatal(err)
	}
	d.TLSName = "wrong.test"
	if err := d.verifyPath(ctx, dial, config); err != Identity {
		t.Fatalf("wrong identity = %v", err)
	}
	d.TLSName = "resolver.example.com"
	lazy := func(context.Context, string, string) (net.Conn, error) {
		client, remote := net.Pipe()
		remote.Close()
		return client, nil
	}
	if err := d.verifyPath(ctx, lazy, config); err == nil {
		t.Fatal("pipe availability was accepted as route proof")
	}
	d.Address = "resolver.test:443"
	if err := d.verifyPath(ctx, dial, config); err != NoEligibleRoute {
		t.Fatalf("circular resolver proof = %v", err)
	}
}

func TestDNSChecksTheQuestionAndFollowsOnlyItsAliases(t *testing.T) {
	query := new(dns.Msg).SetQuestion("origin.test.", dns.TypeAAAA)
	answer := new(dns.Msg).SetReply(query)
	for _, record := range []string{
		"unrelated.test. 2 IN AAAA ::1",
		"origin.test. 6 IN CNAME alias.test.",
		"alias.test. 10 IN AAAA 3000::1",
	} {
		rr, err := dns.NewRR(record)
		if err != nil {
			t.Fatal(err)
		}
		answer.Answer = append(answer.Answer, rr)
	}
	result, err := checkedDNSAnswer(query, answer)
	if err != nil || result.TTL != 6*time.Second || len(result.Addresses) != 1 || result.Addresses[0] != netip.MustParseAddr("3000::1") {
		t.Fatalf("answer = %+v, %v", result, err)
	}
	answer.Question[0].Name = "forged.test."
	if _, err := checkedDNSAnswer(query, answer); err != AddressRejected {
		t.Fatalf("forged question = %v", err)
	}
}

func TestDoHBodyReadTimeoutReportsUnavailable(t *testing.T) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, remote := net.Pipe()
		go func() {
			defer remote.Close()
			secured := tls.Server(remote, fixture.TLS)
			request, err := http.ReadRequest(bufio.NewReader(secured))
			if err != nil {
				return
			}
			if _, err := io.Copy(io.Discard, request.Body); err != nil {
				return
			}
			const partial = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 16\r\n\r\nx"
			if _, err := io.WriteString(secured, partial); err != nil {
				return
			}
			// net.Pipe has delivered the TLS record containing the headers and partial body.
			_ = client.SetReadDeadline(time.Now())
			// Closing the connection writes a TLS alert, which net.Pipe holds until it is read.
			_, _ = io.Copy(io.Discard, remote)
		}()
		return client, nil
	}
	resolver := DNS{Transport: "doh", Address: "127.0.0.1:443", TLSName: "resolver.example.com"}
	query, err := resolver.resolver(dial, true, &tls.Config{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := query(ctx, "origin.test", IPv6); err != Unavailable || ctx.Err() != nil {
		t.Fatalf("body read timeout = %v, lookup context = %v", err, ctx.Err())
	}
}
