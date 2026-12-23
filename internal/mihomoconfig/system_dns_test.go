//go:build !no_mihomo

package mihomoconfig

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/dns"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// Package variables run after mihomo's init and before ours.
var upstreamSystemResolver = resolver.SystemResolver

func TestSystemResolverReplacedBeforeFirstDial(t *testing.T) {
	if resolver.SystemResolver == upstreamSystemResolver {
		t.Fatal("a dial without a session can still reach mihomo's built-in public resolvers")
	}
	if resolver.SystemResolver == nil || !resolver.SystemResolver.Invalid() {
		t.Fatal("no resolver installed for a dial without a session")
	}
}

func TestSystemDNSWithoutSession(t *testing.T) {
	wantDials(t, "android", systemNameservers("android"), []string{"1.1.1.1:53", "8.8.8.8:53"}, "")
	for _, platform := range []string{"windows", "linux"} {
		ns := systemNameservers(platform)
		if len(ns) != 1 || ns[0].Net != "system" || ns[0].Addr != "" {
			t.Errorf("%s: want only the device DNS client, got %v", platform, ns)
		}
	}
}

func TestSystemDNSDoesNotKeepSessionAnswers(t *testing.T) {
	server := func(address string) string {
		t.Helper()
		socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		started := make(chan struct{})
		srv := &D.Server{PacketConn: socket, NotifyStartedFunc: func() { close(started) }, Handler: D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
			reply := new(D.Msg).SetReply(q)
			rr, _ := D.NewRR("server.test. 600 IN A " + address)
			reply.Answer = []D.RR{rr}
			_ = w.WriteMsg(reply)
		})}
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
		return socket.LocalAddr().String()
	}
	idle := dns.NewResolver(dns.Config{Main: []dns.NameServer{{Addr: server("127.0.0.2")}}}).Resolver
	if resolver.SystemResolver != &systemDNS {
		t.Fatal("the process is not using the core's system resolver")
	}
	previous := systemDNS.current.Swap(idle)
	defer systemDNS.current.Store(previous)
	check := func(want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		ips, err := resolver.LookupIPv4WithResolver(ctx, "server.test", nil)
		if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr(want) {
			t.Fatalf("lookup = %v, %v, want %s", ips, err, want)
		}
	}
	check("127.0.0.2")
	restore, err := systemDNS.use(dnsconfig.Config{Servers: []string{server("127.0.0.3")}})
	if err != nil {
		t.Fatal(err)
	}
	check("127.0.0.3")
	restore()
	check("127.0.0.2")
}
