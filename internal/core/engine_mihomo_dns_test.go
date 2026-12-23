//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
	D "github.com/miekg/dns"
)

type dnsTestExit struct {
	*outbound.Base
	dials  atomic.Int32
	socket C.PacketConn
}

func (e *dnsTestExit) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	e.dials.Add(1)
	if e.socket != nil {
		return e.socket, nil
	}
	return nil, errors.New("test exit refused the query")
}

func dnsTestConfig() (*config.Config, *dnsTestExit) {
	exit := &dnsTestExit{Base: outbound.NewBase(outbound.BaseOption{Name: "exit", Type: C.Reject, UDP: true})}
	server := dns.NameServer{Addr: "192.0.2.53:53", ProxyName: "exit"}
	return &config.Config{
		Proxies: map[string]C.Proxy{"exit": adapter.NewProxy(exit)},
		DNS: &config.DNS{
			NameServer:        []dns.NameServer{server},
			NameServerPolicy:  []dns.Policy{{NameServers: []dns.NameServer{server}}},
			DefaultNameserver: []dns.NameServer{{Addr: "192.0.2.54:53"}},
		},
	}, exit
}

type heldDNSPolicy struct {
	entered atomic.Bool
	release chan struct{}
}

func (p *heldDNSPolicy) MatchDomain(string) bool {
	p.entered.Store(true)
	<-p.release
	return true
}

func TestMihomoDNSCanceledLookupCannotUseReplacement(t *testing.T) {
	previous, providers := mihomoTunnel.Proxies(), mihomoTunnel.Providers()
	t.Cleanup(func() { mihomoTunnel.UpdateProxies(previous, providers) })
	synctest.Test(t, func(t *testing.T) {
		run := newMihomoRun(&engineSession{})
		old, first := dnsTestConfig()
		run.config = old
		mihomoTunnel.UpdateProxies(old.Proxies, nil)
		policy := &heldDNSPolicy{release: make(chan struct{})}
		old.DNS.NameServerPolicy[0].Matcher = policy
		if err := run.bindDNS(old); err != nil {
			t.Fatal(err)
		}
		resolvers := dns.NewResolver(dns.Config{Policy: old.DNS.NameServerPolicy})
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() {
			_, err := resolvers.ExchangeContext(ctx, new(D.Msg).SetQuestion("pending.example.", D.TypeA))
			result <- err
		}()
		synctest.Wait()
		if !policy.entered.Load() {
			t.Error("query never reached the resolver policy")
		}
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Errorf("query returned %v", err)
		}
		synctest.Wait()
		run.endLife()
		run.dns.pause()
		next, second := dnsTestConfig()
		mihomoTunnel.UpdateProxies(next.Proxies, nil)
		close(policy.release)
		synctest.Wait()
		if first.dials.Load() != 0 || second.dials.Load() != 0 {
			t.Errorf("detached lookup dialed old exit %d times and new exit %d times", first.dials.Load(), second.dials.Load())
		}
	})
}

func TestMihomoDNSBindsOnlyTheAppliedConfig(t *testing.T) {
	run := newMihomoRun(&engineSession{})
	defer run.endLife()
	defer run.dns.pause()
	old, first := dnsTestConfig()
	next, second := dnsTestConfig()
	run.config = old
	for _, mihomoConfig := range []*config.Config{old, next} {
		if err := run.bindDNS(mihomoConfig); err != nil {
			t.Fatal(err)
		}
		d := mihomoConfig.DNS
		if d.NameServer[0].ProxyAdapter == nil || d.NameServer[0].ProxyAdapter != d.NameServerPolicy[0].NameServers[0].ProxyAdapter {
			t.Fatal("resolver and policy did not share their session exit")
		}
		if direct := d.DefaultNameserver[0].ProxyAdapter; direct == nil || direct.Type() != C.Direct {
			t.Fatal("bootstrap resolver is not bound to a direct transport")
		}
	}
	dial := func(mihomoConfig *config.Config) {
		_, _ = mihomoConfig.DNS.NameServer[0].ProxyAdapter.ListenPacketContext(t.Context(), &C.Metadata{Type: C.INNER})
	}
	dial(old)
	dial(next)
	if first.dials.Load() != 1 || second.dials.Load() != 0 {
		t.Fatal("staging the replacement changed the active resolver")
	}
	run.dns.pause()
	run.config = next
	run.dns.resume()
	dial(old)
	dial(next)
	if first.dials.Load() != 1 || second.dials.Load() != 1 {
		t.Fatal("a retired DNS exit survived the reset or the new exit did not open")
	}
	missing, _ := dnsTestConfig()
	missing.DNS.NameServerPolicy[0].NameServers[0].ProxyName = "absent"
	if err := run.bindDNS(missing); err == nil {
		t.Fatal("unresolved policy target accepted")
	}
}

type heldDNSService struct {
	started chan struct{}
	release chan struct{}
}

func (s heldDNSService) ServeMsg(_ context.Context, request *D.Msg) (*D.Msg, error) {
	close(s.started)
	<-s.release
	return new(D.Msg).SetReply(request), nil
}

type dnsTestWriter struct {
	writes      atomic.Int32
	destination metadata.Socksaddr
	headroom    int
	reply       []byte
}

func (*dnsTestWriter) FrontHeadroom() int { return 32 }

func (w *dnsTestWriter) WritePacket(packet *buf.Buffer, destination metadata.Socksaddr) error {
	w.destination = destination
	w.headroom = packet.Start()
	w.reply = append([]byte(nil), packet.Bytes()...)
	w.writes.Add(1)
	packet.Release()
	return nil
}

func TestMihomoDNSRetiresTheListenerBeforeChangingService(t *testing.T) {
	previous := resolver.DefaultService
	t.Cleanup(func() { resolver.DefaultService = previous })
	synctest.Test(t, func(t *testing.T) {
		service := heldDNSService{started: make(chan struct{}), release: make(chan struct{})}
		resolver.DefaultService = service
		run := newMihomoRun(&engineSession{})
		writer := &dnsTestWriter{}
		wire, err := new(D.Msg).SetQuestion("held.example.", D.TypeA).Pack()
		if err != nil {
			t.Fatal(err)
		}
		query := buf.NewSize(len(wire))
		_, _ = query.Write(wire)
		flow := metadata.Metadata{Destination: metadata.ParseSocksaddr("192.0.2.53:53")}
		run.tunFlows.NewPacket(t.Context(), flow.Source.AddrPort(), query, flow, func(network.PacketConn) network.PacketWriter { return writer })
		<-service.started
		stopped := make(chan struct{})
		go func() {
			run.endLife()
			run.dns.pause()
			close(stopped)
		}()
		synctest.Wait()
		select {
		case <-stopped:
			t.Error("the session retired while the query was in the old service")
		default:
		}
		close(service.release)
		<-stopped
		if writer.writes.Load() != 0 || query.Len() != 0 {
			t.Fatal("late answer reached the TUN or its query buffer was retained")
		}
	})
}

func TestMihomoResetRefusesAQueryWhileItAppliesTheConfig(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	run := runningMihomo(t, mihomoTeardownConfig)
	service := heldDNSService{started: make(chan struct{}), release: make(chan struct{})}
	close(service.release)
	resolver.DefaultService = service
	wire, err := new(D.Msg).SetQuestion("late.example.", D.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	query := buf.NewSize(len(wire))
	_, _ = query.Write(wire)
	writer := &dnsTestWriter{}
	retired := run.admitDNS(nil)
	retired.jobs.Done()

	// Applying a config first waits for the fake addresses.
	mihomoFakePools.mu.Lock()
	apply := sync.OnceFunc(mihomoFakePools.mu.Unlock)
	defer apply()
	done := make(chan struct{})
	go func() { defer close(done); run.resetConnections() }()
	var resumed *mihomoDNSWork
	waitFor(t, "the reset to resume the session's lookups", func() bool {
		if resumed = run.admitDNS(nil); resumed == nil {
			return false
		}
		resumed.jobs.Done()
		return resumed != retired
	})
	run.relayDNS(query, metadata.ParseSocksaddr("192.0.2.53:53"), func(network.PacketConn) network.PacketWriter { return writer })
	resumed.jobs.Wait()
	select {
	case <-service.started:
		t.Error("the query reached the service being replaced")
	default:
	}
	if writer.writes.Load() != 0 || query.Len() != 0 {
		t.Errorf("writes=%d retained query bytes=%d", writer.writes.Load(), query.Len())
	}
	apply()
	<-done
	if run.dns.applying.Load() {
		t.Error("the reset left the apps' queries refused")
	}
}

func TestMihomoDNSReturnsTheAnswerToTheTUN(t *testing.T) {
	previous := resolver.DefaultService
	t.Cleanup(func() { resolver.DefaultService = previous })
	synctest.Test(t, func(t *testing.T) {
		service := heldDNSService{started: make(chan struct{}), release: make(chan struct{})}
		close(service.release)
		resolver.DefaultService = service
		run := newMihomoRun(&engineSession{})
		defer run.endLife()
		defer run.dns.pause()
		writer := &dnsTestWriter{}
		request := new(D.Msg).SetQuestion("answer.example.", D.TypeA)
		request.Id = 0x84ab
		wire, err := request.Pack()
		if err != nil {
			t.Fatal(err)
		}
		query := buf.NewSize(len(wire))
		_, _ = query.Write(wire)
		flow := metadata.Metadata{
			Source:      metadata.ParseSocksaddr("192.0.2.3:51500"),
			Destination: metadata.ParseSocksaddr("192.0.2.53:53"),
		}
		run.tunFlows.NewPacket(t.Context(), flow.Source.AddrPort(), query, flow, func(network.PacketConn) network.PacketWriter { return writer })
		synctest.Wait()
		if writer.writes.Load() != 1 || writer.destination != flow.Destination || writer.headroom < writer.FrontHeadroom() || query.Len() != 0 {
			t.Fatalf("writes=%d destination=%v headroom=%d retained query bytes=%d", writer.writes.Load(), writer.destination, writer.headroom, query.Len())
		}
		var reply D.Msg
		if err := reply.Unpack(writer.reply); err != nil {
			t.Fatal(err)
		}
		if !reply.Response || reply.Rcode != D.RcodeSuccess || reply.Id != request.Id || len(reply.Question) != 1 || reply.Question[0] != request.Question[0] {
			t.Fatalf("unexpected DNS reply: %v", &reply)
		}
	})
}

type dnsTestSocket struct {
	C.PacketConn
	closed atomic.Bool
}

func (s *dnsTestSocket) Close() error {
	s.closed.Store(true)
	return nil
}

func TestMihomoDNSPauseClosesOpenResolverSocket(t *testing.T) {
	run := newMihomoRun(&engineSession{})
	defer run.endLife()
	mihomoConfig, exit := dnsTestConfig()
	run.config = mihomoConfig
	socket := &dnsTestSocket{}
	exit.socket = socket
	if err := run.bindDNS(mihomoConfig); err != nil {
		t.Fatal(err)
	}
	conn, err := mihomoConfig.DNS.NameServer[0].ProxyAdapter.ListenPacketContext(t.Context(), &C.Metadata{Type: C.INNER})
	if err != nil {
		t.Fatal(err)
	}
	if conn == nil || socket.closed.Load() {
		t.Fatal("expected an open resolver socket")
	}
	run.dns.pause()
	if !socket.closed.Load() {
		t.Fatal("pause left the resolver socket open")
	}
}

func TestMihomoDNSDirectTCPUsesTheConfiguredBootstrap(t *testing.T) {
	bootstrap, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &D.Server{PacketConn: bootstrap, Handler: D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
		answer := new(D.Msg).SetReply(q)
		if q.Question[0].Name == "resolver.example." && q.Question[0].Qtype == D.TypeA {
			record, _ := D.NewRR("resolver.example. 60 IN A 127.0.0.1")
			answer.Answer = []D.RR{record}
		}
		_ = w.WriteMsg(answer)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	run := newMihomoRun(&engineSession{})
	defer run.endLife()
	defer run.dns.pause()
	mihomoConfig, _ := dnsTestConfig()
	mihomoConfig.DNS.DefaultNameserver = []dns.NameServer{{Net: "udp", Addr: bootstrap.LocalAddr().String()}}
	mihomoConfig.DNS.NameServer = []dns.NameServer{{Net: "tls", Addr: net.JoinHostPort("resolver.example", port)}}
	run.config = mihomoConfig
	if err := run.bindDNS(mihomoConfig); err != nil {
		t.Fatal(err)
	}
	target := mihomoConfig.DNS.NameServer[0]
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := mihomoTunnel.NewDNSDialer(nil, target.ProxyAdapter, "").DialContext(ctx, "tcp", target.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.RemoteAddr().String() != listener.Addr().String() {
		t.Fatalf("wrong resolver address: %v", conn.RemoteAddr())
	}
}

func TestMihomoDNSDirectUDPOnlyAcceptsTheResolver(t *testing.T) {
	open := func() net.PacketConn {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	server, other := open(), open()
	run := newMihomoRun(&engineSession{})
	defer run.endLife()
	defer run.dns.pause()
	mihomoConfig, _ := dnsTestConfig()
	run.config = mihomoConfig
	if err := run.bindDNS(mihomoConfig); err != nil {
		t.Fatal(err)
	}
	exit := mihomoConfig.DNS.DefaultNameserver[0].ProxyAdapter
	conn, err := mihomoTunnel.NewDNSDialer(nil, exit, "").DialContext(t.Context(), "udp", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(3 * time.Second)
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := server.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	var b [32]byte
	_, client, err := server.ReadFrom(b[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.WriteTo([]byte("foreign"), client); err != nil {
		t.Fatal(err)
	}
	if _, err := server.WriteTo([]byte("answer"), client); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(b[:]); err != nil || string(b[:n]) != "answer" {
		t.Fatalf("resolver returned %q, %v", b[:n], err)
	}
}

func TestMihomoDNSDelayedPlainTransportCannotUseReplacement(t *testing.T) {
	run := newMihomoRun(&engineSession{})
	defer run.endLife()
	defer run.dns.pause()
	old, _ := dnsTestConfig()
	old.DNS.NameServer = []dns.NameServer{{Net: "tls", Addr: "plain.example:853"}}
	run.config = old
	if err := run.bindDNS(old); err != nil {
		t.Fatal(err)
	}
	server := old.DNS.NameServer[0]
	exit, ok := server.ProxyAdapter.(*mihomoDNSExit)
	if !ok || exit != old.DNS.DefaultNameserver[0].ProxyAdapter || exit.Type() != C.Direct || exit.IsL3Protocol(&C.Metadata{}) {
		t.Fatal("plain DNS must resolve inside its guarded direct transport")
	}
	// Replace only the socket implementation so an admission regression
	// cannot make a real connection.
	_, probe := dnsTestConfig()
	exit.ProxyAdapter = probe
	dialer := mihomoTunnel.NewDNSDialer(nil, server.ProxyAdapter, server.ProxyName)
	retry := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		<-retry
		_, err := dialer.DialContext(t.Context(), "tcp", server.Addr)
		result <- err
	}()
	run.dns.pause()
	run.config, _ = dnsTestConfig()
	run.dns.resume()
	close(retry)
	if err := <-result; !errors.Is(err, errSessionEnded) {
		t.Fatalf("delayed DNS retry returned %v", err)
	}
	_, err := old.DNS.DefaultNameserver[0].ProxyAdapter.ListenPacketContext(t.Context(), &C.Metadata{Type: C.INNER})
	if !errors.Is(err, errSessionEnded) || probe.dials.Load() != 0 {
		t.Fatalf("retired bootstrap reached a socket: %v, %d dials", err, probe.dials.Load())
	}
}
