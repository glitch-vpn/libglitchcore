//go:build integration && !no_xray

package smoke

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

func TestSmoke_XrayDNSRecords(t *testing.T) {
	core.Initialize()
	ev := captureEvents(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stub := &D.Server{Listener: listener, Handler: D.HandlerFunc(func(w D.ResponseWriter, req *D.Msg) {
		if len(req.Question) != 1 {
			return
		}
		reply := new(D.Msg).SetReply(req)
		reply.Answer = []D.RR{&D.TXT{
			Hdr: D.RR_Header{Name: req.Question[0].Name, Rrtype: D.TypeTXT, Class: D.ClassINET, Ttl: 60},
			Txt: []string{"from the tunnel"},
		}}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = stub.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = listener.Close()
		_ = stub.Shutdown()
	})

	upstream := startVlessServerTo(t, "", listener.Addr().String())
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#DnsRecords", testUUID, upstream)
	port := startEngineInProxyMode(t, "xray", link, map[string]string{
		"routingTiers":      `[{"block":["domain:blocked.test"]}]`,
		"probeUrl":          "http://127.0.0.1:1/",
		"resolveExternalIp": "0",
	}, &dnsconfig.Config{
		Mode:    dnsconfig.ModeFakeIP,
		Servers: []string{"tcp://127.0.0.3:53"},
	})
	ev.waitFor(t, core.EngineConnected, 30*time.Second)

	for _, name := range []string{"proxied.test.", "blocked.test."} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := socksDialer(t, port).DialContext(ctx, "tcp", "127.0.0.3:53")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			deadline, _ := ctx.Deadline()
			_ = conn.SetDeadline(deadline)
			stream := &D.Conn{Conn: conn}
			if err := stream.WriteMsg(new(D.Msg).SetQuestion(name, D.TypeTXT)); err != nil {
				t.Fatal(err)
			}
			reply, err := stream.ReadMsg()
			if err != nil {
				t.Fatal(err)
			}
			if name == "blocked.test." {
				if reply.Rcode != D.RcodeRefused || len(reply.Answer) != 0 {
					t.Fatalf("want REFUSED, got %s", reply)
				}
				return
			}
			if len(reply.Answer) != 1 || reply.Answer[0].String() != "proxied.test.\t60\tIN\tTXT\t\"from the tunnel\"" {
				t.Fatalf("want the upstream TXT, got %s", reply)
			}
		})
	}
}
