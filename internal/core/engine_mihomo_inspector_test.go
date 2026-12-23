//go:build !no_mihomo

package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/conninspect"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/loopback"
	C "github.com/metacubex/mihomo/constant"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// recordingMihomo is a proxy session of two servers in a group, both stood in
// for in process, that refuses blocked.test. records are its connections so far.
func recordingMihomo(t *testing.T) (records func() []conninspect.Record) {
	t.Helper()
	skipWhereMihomoRaces(t)
	x := newMihomoSessionController(t)
	replaceController(t, x)
	req, _ := mihomoProxyStart(t, mihomoSessionHome(t))
	req.Config += "\n" + mihomoSessionTestLink + "2"
	req.Opts["routingTiers"] = `[{"block":["domain:blocked.test"]}]`
	if result := x.HandleMihomoStart(req); result != glitchCoreResultSuccess {
		t.Fatalf("the session did not start: %d", result)
	}
	waitFor(t, "the session", func() bool { return x.runs("mihomo") })
	// A reset of its connections would bring the real servers back.
	x.current.Load().stopLiveness()
	for _, proxy := range mihomoTunnel.Proxies() {
		if followed, ok := proxy.(*adapter.Proxy).ProxyAdapter.(*followedOutbound); ok && followed.leaf == mihomoLeafServer {
			followed.ProxyAdapter = standInServer{outbound.NewBase(outbound.BaseOption{Name: followed.Name(), Type: C.Vless, UDP: true})}
		}
	}
	var mu sync.Mutex
	var got []conninspect.Record
	setStatusSink(func(code int32, message string) {
		var record conninspect.Record
		if code != ConnEvent || json.Unmarshal([]byte(message), &record) != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		got = append(got, record)
	})
	t.Cleanup(func() { setStatusSink(nil) })
	applyConnInspector(true)
	t.Cleanup(func() { applyConnInspector(false) })
	return func() []conninspect.Record {
		awaitDelivery(t)
		mu.Lock()
		defer mu.Unlock()
		return append([]conninspect.Record(nil), got...)
	}
}

// standInServer refuses refused.test and hangs up on every other connection.
type standInServer struct{ *outbound.Base }

func (s standInServer) DialContext(_ context.Context, m *C.Metadata) (C.Conn, error) {
	if m.Host == "refused.test" {
		// Any other error is tried ten times.
		return nil, errors.Join(loopback.ErrReject, errors.New("refused"))
	}
	here, there := net.Pipe()
	_ = there.Close()
	return outbound.NewConn(here, s), nil
}

func (s standInServer) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return outbound.NewPacketConn(pc, s), nil
}

func awaitDelivery(t *testing.T) {
	t.Helper()
	delivered := make(chan struct{})
	deferredStatus.offer(statusEvent{callback: func(int32, string) { close(delivered) }}, true)
	select {
	case <-delivered:
	case <-time.After(5 * time.Second):
		t.Fatal("the events were not delivered")
	}
}

func clientFlow(network C.NetWork, host string) *C.Metadata {
	return &C.Metadata{NetWork: network, Type: C.SOCKS5, InName: "proxy", Host: host, DstPort: 443,
		SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 5000}
}

// openThenClose carries a connection that is over as soon as mihomo took it.
func openThenClose(host string) {
	client, engine := net.Pipe()
	go func() {
		_, _ = client.Write([]byte("x"))
		_ = client.Close()
	}()
	mihomoTunnel.Tunnel.HandleTCPConn(engine, clientFlow(C.TCP, host))
}

func TestMihomoInspector_RecordsAConnectionHoweverShort(t *testing.T) {
	records := recordingMihomo(t)
	openThenClose("site.test")
	openThenClose("blocked.test")
	openThenClose("refused.test")

	got := records()
	if len(got) != 2 {
		t.Fatalf("recorded %+v, want the site's and the blocked one, and no failed dial", got)
	}
	site, blocked := got[0], got[1]
	names := mihomoTunnel.Proxies()
	if _, group := names[site.Outbound]; group || site.Outbound == "" {
		t.Errorf("outbound %q, want the group with the server it picked", site.Outbound)
	}
	site.Outbound, site.Recording, blocked.Recording = "", 0, 0
	if want := (conninspect.Record{Engine: "mihomo", Src: "127.0.0.1:5000", Status: "accepted", Network: "tcp",
		Host: "site.test", Port: "443", Inbound: "proxy", Rule: "Match"}); site != want {
		t.Errorf("recorded %+v, want %+v", site, want)
	}
	if want := (conninspect.Record{Engine: "mihomo", Src: "127.0.0.1:5000", Status: "rejected", Network: "tcp",
		Host: "blocked.test", Port: "443", Inbound: "proxy", Outbound: "REJECT", Rule: "DomainSuffix blocked.test"}); blocked != want {
		t.Errorf("recorded %+v, want %+v", blocked, want)
	}
}

func TestMihomoInspector_LeavesOutWhatBeganBeforeItOrEndedAfterIt(t *testing.T) {
	records := recordingMihomo(t)
	applyConnInspector(false)
	openThenClose("before.test")
	standing := trackedOwnDial(t, "own-before.test", true)
	defer standing.Close()

	applyConnInspector(true)
	time.Sleep(50 * time.Millisecond) // a tick of a coarse clock
	later := trackedOwnDial(t, "own.test", true)
	defer later.Close()
	hop := trackedOwnDial(t, "hop.test", false)
	defer hop.Close()
	openThenClose("during.test")
	// Two polls, so a connection that stays open could be recorded twice.
	time.Sleep(1600 * time.Millisecond)

	var hosts []string
	for _, record := range records() {
		hosts = append(hosts, record.Host)
	}
	if len(hosts) != 2 || hosts[0] != "during.test" || hosts[1] != "own.test" {
		t.Errorf("recorded %q, want during.test and own.test once each", hosts)
	}

	applyConnInspector(false)
	openThenClose("after.test")
	if after := records(); len(after) != len(hosts) {
		t.Errorf("recorded %+v after the end", after[len(hosts):])
	}
}

// trackedOwnDial is a dial of mihomo's own that stays open: a DNS client's
// through the session's exit, or one to a later server of a chain.
func trackedOwnDial(t *testing.T, host string, dns bool) C.Conn {
	t.Helper()
	run := globalController.Load().current.Load().run.(*mihomoRun)
	config := everyLeaf()
	run.followOutbounds(config)
	var exit C.ProxyAdapter = config.Proxies["DIRECT"]
	if dns {
		exit = &mihomoDNSExit{ProxyAdapter: exit, run: run, config: run.config}
	}
	own := &C.Metadata{NetWork: C.TCP, Type: C.INNER, Host: host, DstPort: 853}
	conn, err := exit.DialContext(t.Context(), own)
	if err != nil {
		t.Fatal(err)
	}
	return statistic.NewTCPTracker(conn, statistic.DefaultManager, own, nil, 0, 0, false)
}

// A listener that takes nothing holds no connection up, and what it left is
// gone once the recording is off.
func TestMihomoInspector_AStalledListenerHoldsNoTraffic(t *testing.T) {
	records := recordingMihomo(t)
	release := make(chan struct{})
	var mu sync.Mutex
	taken := 0
	setStatusSink(func(code int32, _ string) {
		if code != ConnEvent {
			return
		}
		mu.Lock()
		taken++
		mu.Unlock()
		<-release
	})
	const connections = maxDeferredStatus + 500
	over := make(chan struct{})
	go func() {
		for range connections {
			openThenClose("site.test")
		}
		close(over)
	}()
	select {
	case <-over:
	case <-time.After(30 * time.Second):
		t.Error("the connections waited for the listener")
	}
	applyConnInspector(false)
	close(release)
	<-over
	_ = records()
	mu.Lock()
	defer mu.Unlock()
	if taken != 1 {
		t.Errorf("%d connections reported, want the one the listener was at", taken)
	}
}

// What was queued as the session or the recording changed is not delivered: the
// listener would read it against the next one.
func TestConnInspector_AQueuedConnectionEndsWithItsRecording(t *testing.T) {
	for name, change := range map[string]func(*engineSession){
		"the session ends":       func(s *engineSession) { s.end() },
		"the recording restarts": func(*engineSession) { applyConnInspector(false); applyConnInspector(true) },
	} {
		t.Run(name, func(t *testing.T) {
			records := recordingMihomo(t)
			held, release := make(chan struct{}), make(chan struct{})
			deferredStatus.offer(statusEvent{callback: func(int32, string) { close(held); <-release }}, true)
			<-held
			openThenClose("past.test")
			// xray's own goroutines hand their connections over the same way.
			globalController.Load().emitConn(conninspect.Record{Engine: "xray", Host: "past.test"})
			change(globalController.Load().current.Load())
			globalController.Load().emitConn(conninspect.Record{Engine: "xray", Host: "present.test"})
			close(release)
			if got := records(); len(got) != 1 || got[0].Host != "present.test" {
				t.Errorf("delivered %+v, want present.test alone", got)
			}
		})
	}
}

// A dial can take longer than the recording its connection was matched in.
func TestMihomoInspector_ADelayedDialIsNotTheNextRecordings(t *testing.T) {
	records := recordingMihomo(t)
	config := everyLeaf()
	newMihomoRun(&engineSession{}).followOutbounds(config)
	config.Rules = []C.Rule{matchRule{}}
	noteRoutes(config)
	flow := clientFlow(C.TCP, "slow.test")
	config.Rules[0].Match(flow, C.RuleMatchHelper{})
	applyConnInspector(false)
	applyConnInspector(true)
	conn, err := config.Proxies["rt-a"].DialContext(t.Context(), flow)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.RemoteDestination()
	if got := records(); len(got) != 0 {
		t.Errorf("recorded %+v, matched in the recording before", got)
	}
}

// A flow names the session that carried it whichever runs by then, and is not
// recorded once its own is over.
func TestMihomoInspector_AFlowIsItsSessions(t *testing.T) {
	records := recordingMihomo(t)
	route := func(s *engineSession, host string) C.Conn {
		run := newMihomoRun(s)
		config := everyLeaf()
		run.followOutbounds(config)
		config.Rules = []C.Rule{matchRule{}}
		noteRoutes(config)
		flow := clientFlow(C.TCP, host)
		if matched, _ := config.Rules[0].Match(flow, C.RuleMatchHelper{}); !matched {
			t.Fatal("the rule took nothing")
		}
		conn, err := config.Proxies["rt-a"].DialContext(t.Context(), flow)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	standing, ended := &engineSession{}, &engineSession{}
	ended.end()
	first, second := route(standing, "standing.test"), route(ended, "ended.test")
	_, _ = first.RemoteDestination(), second.RemoteDestination()
	if route := first.(*mihomoTCPFlow).route; route.rule != nil {
		t.Error("a recorded flow holds the rule that took it")
	}

	got := records()
	if len(got) != 1 || got[0].Host != "standing.test" || got[0].Outbound != "rt-a" {
		t.Errorf("recorded %+v, want standing.test through rt-a alone", got)
	}
}

type matchRule struct{}

func (matchRule) RuleType() C.RuleType                                { return C.MATCH }
func (matchRule) Match(*C.Metadata, C.RuleMatchHelper) (bool, string) { return true, "rt-a" }
func (matchRule) Adapter() string                                     { return "rt-a" }
func (matchRule) Payload() string                                     { return "" }
func (matchRule) ProviderNames() []string                             { return nil }

// Every datagram of a client's socket is one connection.
func TestMihomoInspector_RecordsAUDPSocketOnce(t *testing.T) {
	records := recordingMihomo(t)
	for range 3 {
		mihomoTunnel.Tunnel.HandleUDPPacket(strayDatagram{}, func() *C.Metadata {
			flow := clientFlow(C.UDP, "")
			flow.DstIP = netip.MustParseAddr("127.0.0.1")
			flow.DstPort = 9
			return flow
		}())
	}
	time.Sleep(300 * time.Millisecond)
	got := records()
	if len(got) != 1 || got[0].Network != "udp" || got[0].Host != "127.0.0.1" || got[0].Status != "accepted" || got[0].Rule != "Match" {
		t.Errorf("recorded %+v, want one UDP connection to 127.0.0.1", got)
	}
}

type strayDatagram struct{}

func (strayDatagram) Data() []byte                                { return []byte("x") }
func (strayDatagram) WriteBack(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (strayDatagram) Drop()                                       {}
func (strayDatagram) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
}

// The app shows the inbound as it is: the tunnel's, the bridge's own three and
// the proxy's.
func TestMihomoConnRecord_NamesTheInbound(t *testing.T) {
	for _, c := range []struct {
		kind       C.Type
		name, want string
	}{
		{C.TUN, "DEFAULT-TUN", "DEFAULT-TUN"},
		{C.TUN, "", "Tun"},
		{C.TUN, mihomoconfig.ForceProxyInName, "forceproxy"},
		{C.TUN, mihomoconfig.ForceDirectInName, "forcedirect"},
		{C.SOCKS5, mihomoconfig.ProxyInName, "proxy"},
	} {
		record := mihomoConnRecord(&C.Metadata{Type: c.kind, InName: c.name}, C.Chain{"DIRECT"}, "Match", "")
		if record.Inbound != c.want {
			t.Errorf("%v %q reads %q, want %q", c.kind, c.name, record.Inbound, c.want)
		}
	}
}
