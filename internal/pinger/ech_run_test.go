//go:build !no_xray

package pinger

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

// Hundreds of servers can hide behind one name, whose DNS server limits how
// often it is asked.
func TestARunAsksForAKeyOnce(t *testing.T) {
	list, err := base64.StdEncoding.DecodeString("AEX+DQBBAAAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=")
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	resolver := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		asked.Add(1)
		reply := new(dns.Msg).SetReply(query)
		reply.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
			Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: list}},
		}}}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = resolver.ActivateAndServe() }()
	t.Cleanup(func() { _ = resolver.Shutdown() })
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	var reached atomic.Int32
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if n, _ := conn.Read(make([]byte, 1)); n > 0 {
					reached.Add(1)
				}
			}()
		}
	}()
	lookup := "&ech=" + url.QueryEscape("front.test+udp://"+socket.LocalAddr().String())
	var links []string
	for i := range 30 {
		transport := []string{"tcp", "ws", "xhttp"}[i%3]
		links = append(links, fmt.Sprintf("vless://00000000-0000-4000-8000-%012d@%s?security=tls&sni=inner.test&type=%s%s", i, server.Addr(), transport, lookup))
	}
	for run := range int32(2) {
		reached.Store(0)
		Measure(Request{Links: links, Engine: "xray", ProbeURL: "http://probe.test/", TimeoutMs: 3000})
		if n := asked.Load(); n != run+1 {
			t.Errorf("after %d runs of %d links the DNS server was asked %d times", run+1, len(links), n)
		}
		if n := reached.Load(); int(n) < len(links) {
			t.Errorf("%d links had the key", n)
		}
	}
}

func TestARunEndsWithItsPings(t *testing.T) {
	share := shareOverRun
	t.Cleanup(func() { shareOverRun = share })
	var measured, ended int
	shareOverRun = func(ctx context.Context) (context.Context, func()) {
		return ctx, func() { ended = measured }
	}
	MeasureWithResults(t.Context(), Request{Links: []string{"none://a", "none://b"}, Concurrency: 1}, nil, func(Result) { measured++ })
	if ended != 2 {
		t.Errorf("the run ended after %d pings of 2", ended)
	}
}
