//go:build with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/metacubex/gvisor/pkg/tcpip/link/pipe"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
	tun "github.com/metacubex/sing-tun"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
)

// The addresses the apps of these tests dial: one a server is asked for, one
// the rules send direct.
var (
	changeTestProxied = netip.MustParseAddr("203.0.113.10")
	changeTestDirect  = netip.MustParseAddr("203.0.113.20")
)

// answeringServer is a SOCKS5 server that answers each line and each datagram
// with its name, what it was asked for and what it was sent.
func answeringServer(t *testing.T, name string) (link string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close(); _ = relay.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := relay.ReadFrom(b)
			if err != nil {
				return
			}
			to, payload, err := socks5.DecodeUDPPacket(b[:n])
			if err != nil {
				continue
			}
			host, _, _ := net.SplitHostPort(to.String())
			answer, _ := socks5.EncodeUDPPacket(to, []byte(name+"|"+host+"|"+string(payload)))
			_, _ = relay.WriteTo(answer, from)
		}
	}()
	serve := func(client net.Conn) {
		defer client.Close()
		greeting := make([]byte, 2)
		if _, err := io.ReadFull(client, greeting); err != nil {
			return
		}
		_, _ = io.CopyN(io.Discard, client, int64(greeting[1]))
		_, _ = client.Write([]byte{5, 0})
		command := make([]byte, 3)
		if _, err := io.ReadFull(client, command); err != nil {
			return
		}
		to, err := socks5.ReadAddr0(client)
		if err != nil {
			return
		}
		if command[1] == 3 { // UDP ASSOCIATE stands as long as this connection
			_, _ = client.Write(append([]byte{5, 0, 0}, socks5.ParseAddrToSocksAddr(relay.LocalAddr())...))
			_, _ = io.Copy(io.Discard, client)
			return
		}
		_, _ = client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		_ = client.(*net.TCPConn).SetLinger(0)
		host, _, _ := net.SplitHostPort(to.String())
		for lines := bufio.NewScanner(client); lines.Scan(); {
			if lines.Text() == "GET /probe HTTP/1.1" {
				// Xray can discard its buffered reply when the proxy socket resets.
				_ = client.(*net.TCPConn).SetLinger(-1)
				for lines.Scan() {
					if lines.Text() == "" {
						_, _ = io.WriteString(client, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
						break
					}
				}
				return
			}
			if _, err := client.Write([]byte(name + "|" + host + "|" + lines.Text() + "\n")); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go serve(client)
		}
	}()
	return "socks5://" + listener.Addr().String()
}

// directHost answers lines and datagrams as "direct", with the port it was
// reached from, standing for whatever the direct outbounds dial.
func directHost(t *testing.T) net.Addr {
	t.Helper()
	port, err := loopbackport.Pick()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.ListenPacket("udp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close(); _ = relay.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := relay.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = relay.WriteTo([]byte("direct|"+strconv.Itoa(int(portOf(from)))+"|"+string(b[:n])), from)
		}
	}()
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				for lines := bufio.NewScanner(client); lines.Scan(); {
					_, _ = client.Write([]byte("direct|" + strconv.Itoa(int(portOf(client.RemoteAddr()))) + "|" + lines.Text() + "\n"))
				}
			}()
		}
	}()
	return listener.Addr()
}

// redirectedXray and redirectedMihomo are the engines with their direct
// outbounds dialing the test's host, whatever they are asked for.
type redirectedXray struct {
	xrayEngine
	t  *testing.T
	to net.Addr
}

func (e redirectedXray) startOnTunnel(_ *CoreController, s *engineSession) (engineRun, error) {
	res, err := s.buildXray()
	if err != nil {
		return nil, err
	}
	redirectFreedom(e.t, res.Config, e.to)
	for i := range res.Config.OutboundConfigs {
		if ob := &res.Config.OutboundConfigs[i]; ob.Protocol == "freedom" {
			settings := map[string]any{}
			_ = json.Unmarshal(*ob.Settings, &settings)
			settings["firewall"] = []map[string]any{{"action": "allow"}}
			raw, _ := json.Marshal(settings)
			*ob.Settings = raw
		}
	}
	run, err := s.startXray(res, true)
	if err != nil {
		return nil, err
	}
	if err := run.buildFlows(); err != nil {
		run.closeAndWait()
		return nil, err
	}
	return run, nil
}

type redirectedMihomo struct {
	mihomoEngine
	to net.Addr
}

func (e redirectedMihomo) startOnTunnel(x *CoreController, s *engineSession) (engineRun, error) {
	run, err := s.buildMihomoForTunnel(x.tunnel)
	if err == nil {
		followed := run.config.Proxies["DIRECT"].(*adapter.Proxy).ProxyAdapter.(*followedOutbound)
		followed.ProxyAdapter = redirectedOutbound{followed.ProxyAdapter, addrPortOf(e.to)}
		run.begin(x.tunnel)
	}
	return run, err
}

type redirectedOutbound struct {
	C.ProxyAdapter
	to netip.AddrPort
}

func (r redirectedOutbound) redirect(m *C.Metadata) *C.Metadata {
	target := *m
	target.Host, target.DstIP, target.DstPort = "", r.to.Addr(), r.to.Port()
	return &target
}

func (r redirectedOutbound) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	return r.ProxyAdapter.DialContext(ctx, r.redirect(m))
}

func (r redirectedOutbound) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	conn, err := r.ProxyAdapter.ListenPacketContext(ctx, r.redirect(m))
	if err != nil {
		return nil, err
	}
	return redirectedPackets{conn, net.UDPAddrFromAddrPort(r.to), net.UDPAddrFromAddrPort(m.AddrPort())}, nil
}

type redirectedPackets struct {
	C.PacketConn
	to, asked net.Addr
}

func (r redirectedPackets) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	data, put, _, err := r.PacketConn.WaitReadFrom()
	return data, put, r.asked, err
}

func (r redirectedPackets) WriteTo(b []byte, _ net.Addr) (int, error) {
	return r.PacketConn.WriteTo(b, r.to)
}

// changeRig is a session of a whole controller on a pipe standing for the
// adapter, with apps at its far end and two servers to change between.
type changeRig struct {
	x       *CoreController
	apps    *stack.Stack
	servers map[string]string
	home    string
	// sniffing is off but where a test is about it: an engine waits up to 200 ms
	// for what it can name in these tests' lines.
	sniffing bool
	events   *sessionEvents
	port     atomic.Int32
	requests atomic.Uint64
}

// sessionEvents are the events a client hears of sessions, in order: a
// lifecycle code as its number, the others by name.
type sessionEvents struct {
	mu    sync.Mutex
	seen  []string
	first int
	// on is called with each, outside the lock.
	on func(event string)
}

func (e *sessionEvents) take(code int32, message string) {
	var event string
	switch {
	case code >= EngineConnecting && code <= EngineStopRejectedNotRunning, code == StatsError, code == LogEvent, code == LogError:
		event = strconv.Itoa(int(code))
	case code == ServerEvent:
		var selection struct {
			Servers []struct{ Port int }
		}
		_ = json.Unmarshal([]byte(message), &selection)
		event = fmt.Sprintf("server %d", selection.Servers[0].Port)
	case code == SessionSwapEvent:
		var swap sessionSwapEvent
		_ = json.Unmarshal([]byte(message), &swap)
		event = strings.TrimSpace(fmt.Sprintf("%s %s>%s %s", swap.Phase, swap.From, swap.Engine, swap.Reason))
	default:
		return
	}
	e.mu.Lock()
	e.seen = append(e.seen, event)
	on := e.on
	e.mu.Unlock()
	if on != nil {
		on(event)
	}
}

func (e *sessionEvents) all() []string {
	return e.since(0)
}

func (e *sessionEvents) checkpoint() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.seen)
}

func (e *sessionEvents) since(before int) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.seen[max(e.first, before):])
}

func (e *sessionEvents) forget() {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Replay can forget events while a change is waiting from an earlier checkpoint.
	e.first = len(e.seen)
}

func (e *sessionEvents) waitFor(t *testing.T, event string, times int) {
	t.Helper()
	count := func() (n int) {
		for _, seen := range e.all() {
			if strings.HasPrefix(seen, event) {
				n++
			}
		}
		return n
	}
	for deadline := time.Now().Add(20 * time.Second); count() < times; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("events %v: want %d of %q", e.all(), times, event)
		}
	}
}

// newChangeRig starts the first of engines, which are the ones the test uses.
func newChangeRig(t *testing.T, engines ...string) *changeRig {
	t.Helper()
	return newChangeRigWithDNS(t, "", engines...)
}

func newChangeRigWithDNS(t *testing.T, server string, engines ...string) *changeRig {
	t.Helper()
	if slices.Contains(engines, "mihomo") {
		skipWhereMihomoRaces(t)
	}
	host := directHost(t)
	route := xrayDirectRoute // it takes a direct flow off this machine
	xrayDirectRoute = nil
	t.Cleanup(func() { xrayDirectRoute = route })
	for _, replaced := range []Engine{redirectedXray{t: t, to: host}, redirectedMihomo{to: host}} {
		production := engineRegistry[replaced.ID()]
		engineRegistry[replaced.ID()] = replaced
		t.Cleanup(func() { engineRegistry[production.ID()] = production })
	}
	coreSide, appSide := pipe.New("", "", tunTestMTU)
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) { return &pipeTun{ep: coreSide}, nil })
	r := &changeRig{
		x: &CoreController{}, events: &sessionEvents{}, home: mihomoSessionHome(t),
		servers: map[string]string{"A": answeringServer(t, "A"), "B": answeringServer(t, "B")},
	}
	t.Cleanup(func() { applyGeoAssetsDir("") })
	t.Cleanup(r.x.closeCurrent)
	setStatusSink(r.events.take)
	t.Cleanup(func() { setStatusSink(nil) })
	request := r.request("A")
	if server != "" {
		request.DNSConfig.Servers = []string{server}
	}
	delete(request.Opts, sessionSwapOption)
	if runtime.GOOS != "windows" { // xray makes no adapter of its own there
		stand, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stand.Close() })
		request.TunFD = int(stand.Fd())
	}
	if result := r.x.engineStart(engines[0], request); result != glitchCoreResultSuccess {
		t.Fatalf("start = %d", result)
	}
	r.events.waitFor(t, "501", 1)
	r.waitForLink(t)
	r.apps = tunApps(t, appSide)
	return r
}

func (r *changeRig) request(server string) EngineStartRequest {
	return EngineStartRequest{
		Config:    r.servers[server],
		DNSConfig: &dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"127.0.0.1:1"}},
		Opts: map[string]string{
			sessionSwapOption:   "1",
			sessionSwapIDOption: strconv.FormatUint(r.requests.Add(1), 10),
			"geoAssetsDir":      r.home,
			"resolveExternalIp": "0",
			"probeUrl":          "http://127.0.0.1:1/probe",
			"routingMode":       "proxy-all",
			"sniffing":          strconv.FormatBool(r.sniffing),
			"routingTiers":      `[{"direct":["` + changeTestDirect.String() + `/32"]}]`,
		},
	}
}

// change asks for the server on the engine and waits until it has it.
func (r *changeRig) change(t *testing.T, engine, server string) {
	t.Helper()
	before := r.events.checkpoint()
	if result := r.x.engineStart(engine, r.request(server)); result != glitchCoreResultSuccess {
		t.Fatalf("change to %s = %d", engine, result)
	}
	r.waitForChange(t, before, engine)
	r.waitForLink(t)
}

func (r *changeRig) waitForLink(t *testing.T) {
	t.Helper()
	s := r.x.current.Load()
	waitFor(t, fmt.Sprintf("%s session %d to report link up (loopback HTTP probe %s)", s.engine, s.mark, s.opts.probeURL), func() bool {
		up, _, known := s.livenessSnapshot()
		return known && up
	})
}

func (r *changeRig) waitForChange(t *testing.T, before int, engine string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
		events := r.events.since(before)
		for _, event := range events {
			if strings.HasPrefix(event, swapSwitched) {
				return
			}
			if strings.HasPrefix(event, swapFailed) {
				t.Fatalf("the change to %s failed: %v", engine, events)
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the change to %s did not end: %v", engine, events)
		}
	}
}

// nextPort varies the port an app dials, so no tuple meets an earlier one's
// TIME_WAIT.
func (r *changeRig) nextPort() uint16 { return uint16(10000 + r.port.Add(1)%40000) }

func (r *changeRig) dial(to netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, r.apps, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: to.Port()}, ipv4.ProtocolNumber)
}

func (r *changeRig) dialUDP(to netip.AddrPort) (net.Conn, error) {
	return gonet.DialUDP(r.apps, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: to.Port()}, ipv4.ProtocolNumber)
}

// askAnswering sends one line or datagram and reads who answered, and what it
// was asked for.
func askAnswering(conn net.Conn, text string) (server, host string, err error) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(text + "\n")); err != nil {
		return "", "", fmt.Errorf("write: %w", err)
	}
	b := make([]byte, 512)
	n, err := conn.Read(b)
	if err != nil {
		return "", "", fmt.Errorf("read: %w", err)
	}
	parts := strings.SplitN(strings.TrimSpace(string(b[:n])), "|", 3)
	if len(parts) != 3 || parts[2] != text {
		return "", "", fmt.Errorf("answered %q", b[:n])
	}
	return parts[0], parts[1], nil
}

func (r *changeRig) resolve(name string) (netip.Addr, error) {
	conn, err := r.dialUDP(netip.AddrPortFrom(tunnelPrefix4.Addr().Next(), 53))
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	query := new(D.Msg)
	query.SetQuestion(name+".", D.TypeA)
	exchange := &D.Conn{Conn: conn}
	if err := exchange.WriteMsg(query); err != nil {
		return netip.Addr{}, err
	}
	answer, err := exchange.ReadMsg()
	if err != nil || len(answer.Answer) == 0 {
		return netip.Addr{}, fmt.Errorf("no answer to the one query for %s: %v, %v", name, answer, err)
	}
	address, _ := netip.AddrFromSlice(answer.Answer[0].(*D.A).A.To4())
	if known, ok := fakeAddressName(address); !ok || known != name {
		return address, fmt.Errorf("%s is at %s, no fake address of it", name, address)
	}
	return address, nil
}

// TCP created before a change must reach EOF or reset, even for a direct route.
func requireChangeClosedTCP(t *testing.T, conn net.Conn) {
	t.Helper()
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, err := conn.Read(make([]byte, 1))
	if late, ok := err.(net.Error); err == nil || ok && late.Timeout() {
		t.Errorf("old TCP connection stayed open: %v", err)
	}
}

func changeRounds() int {
	if os.Getenv("GLITCH_TEST_SHORT_SESSION_CHANGES") == "1" {
		return min(sessionChangeRounds, 10)
	}
	return sessionChangeRounds
}

type checkingMihomo struct {
	mihomoEngine
	beforeBuild func(*engineSession)
}

func (e checkingMihomo) startOnTunnel(x *CoreController, s *engineSession) (engineRun, error) {
	e.beforeBuild(s)
	return e.mihomoEngine.startOnTunnel(x, s)
}

func TestSessionChange_MihomoSystemDNS(t *testing.T) {
	for _, platform := range []string{"android", "windows"} {
		t.Run(platform, func(t *testing.T) { mihomoSystemDNSFollowsTheSession(t, platform) })
	}
}

func mihomoSystemDNSFollowsTheSession(t *testing.T, goos string) {
	platform := mihomoDNSPlatform
	mihomoDNSPlatform = goos
	t.Cleanup(func() { mihomoDNSPlatform = platform })
	server := func(ip string) string {
		return answerDNS(t, map[string]string{"server.test.": ip})
	}
	idle, a, b := server("127.0.0.1"), server("127.0.0.2"), server("127.0.0.3")
	restore, err := mihomoconfig.UseSessionDNS(dnsconfig.Config{Servers: []string{idle}}, goos)
	if err != nil || restore == nil {
		t.Fatalf("setting idle DNS: %v", err)
	}
	t.Cleanup(restore)
	check := func(when, want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		ips, err := resolver.SystemResolver.LookupIPv4(ctx, "server.test")
		if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr(want) {
			t.Errorf("%s: system DNS returned %v, %v, want %s", when, ips, err, want)
		}
	}

	r := newChangeRigWithDNS(t, a, "mihomo")
	check("start A", "127.0.0.2")
	// Each build saves the current resolver for its own close. Even the
	// rollback must start from idle, after the failed run has closed.
	var builds []string
	engineRegistry["mihomo"] = checkingMihomo{beforeBuild: func(s *engineSession) {
		builds = append(builds, strings.Join(s.opts.dns.Servers, ","))
		check(fmt.Sprintf("before build %d", len(builds)), "127.0.0.1")
	}}
	req := r.request("B")
	req.DNSConfig.Servers = []string{b}
	before := r.events.checkpoint()
	if got := r.x.engineStart("mihomo", req); got != glitchCoreResultSuccess {
		t.Fatalf("change = %d", got)
	}
	r.waitForChange(t, before, "mihomo")
	check("change to B", "127.0.0.3")

	req = r.request("A")
	req.Config = "nonsense://x"
	req.DNSConfig.Servers = []string{a}
	if got := r.x.engineStart("mihomo", req); got != glitchCoreResultSuccess {
		t.Fatalf("change = %d", got)
	}
	r.events.waitFor(t, "failed mihomo>mihomo start", 1)
	check("rollback to B", "127.0.0.3")
	if !slices.Equal(builds, []string{b, a, b}) {
		t.Errorf("builds = %v, want B, failed A, restored B", builds)
	}
	if got := r.x.engineStop("mihomo"); got != glitchCoreResultSuccess {
		t.Fatalf("stop = %d", got)
	}
	r.events.waitFor(t, "504", 1)
	check("stop", "127.0.0.1")

	s := &engineSession{
		x: r.x, engine: "mihomo", links: []string{req.Config},
		opts: engineOpts{proxyPort: 1080, geoAssetsDir: r.home, dns: *req.DNSConfig},
	}
	if err := r.x.launchMihomo(s, nil); err == nil {
		s.run.close()
		t.Fatal("invalid config started")
	} else if !strings.Contains(err.Error(), "config build") {
		t.Fatalf("want config build failure, got %v", err)
	}
	check("failed start", "127.0.0.1")
}

func TestSessionChange_MihomoServerResolvers(t *testing.T) {
	r := newChangeRig(t, "mihomo")
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	answer := answerDNS(t, map[string]string{"server.test.": "127.0.0.1"})
	swap := func(servers ...string) *mihomoRun {
		t.Helper()
		req := r.request("B")
		req.DNS = "1.1.1.1"
		req.DNSConfig.Servers = servers
		before := r.events.checkpoint()
		if got := r.x.engineStart("mihomo", req); got != glitchCoreResultSuccess {
			t.Fatalf("change = %d", got)
		}
		r.waitForChange(t, before, "mihomo")
		return r.x.current.Load().run.(*mihomoRun)
	}
	for _, pair := range [][]string{{silent.LocalAddr().String(), answer}, {answer, silent.LocalAddr().String()}} {
		run := swap(pair...)
		for i := range 2 {
			if i == 1 {
				run.resetConnections()
			}
			mihomoConfigMu.RLock()
			servers, lookup := run.config.DNS.ProxyServerNameserver, resolver.ProxyServerHostResolver
			mihomoConfigMu.RUnlock()
			if len(servers) != 2 || servers[0].Addr != pair[0] || servers[1].Addr != pair[1] || lookup == nil {
				t.Fatalf("server resolvers = %v, want %v", servers, pair)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			ips, err := lookup.LookupIPv4(ctx, "server.test")
			if list, err := lookup.ResolveECH(ctx, "server.test"); err == nil || ctx.Err() != nil {
				t.Errorf("an empty ECH list was handed on as %v, %v", list, err)
			}
			cancel()
			if err != nil || len(ips) != 1 || !ips[0].IsLoopback() {
				t.Fatalf("lookup with %v = %v, %v", pair, ips, err)
			}
		}
	}

	automatic := swap()
	req := r.request("A")
	req.Config = "nonsense://x"
	if got := r.x.engineStart("mihomo", req); got != glitchCoreResultSuccess {
		t.Fatalf("change = %d", got)
	}
	r.events.waitFor(t, "failed mihomo>mihomo start", 1)
	restored := r.x.current.Load().run.(*mihomoRun)
	if restored == automatic {
		t.Fatal("failed change did not rebuild the session")
	}
	want := []string{"1.1.1.1"}
	if runtime.GOOS == "android" || runtime.GOOS == "windows" {
		want = []string{"easytier://servers"}
	}
	for _, run := range []*mihomoRun{automatic, restored} {
		if got := run.session.opts.dns.Servers; len(got) != 0 {
			t.Errorf("automatic became an explicit choice of %v", got)
		}
		if got := run.raw.DNS.ProxyServerNameserver; !slices.Equal(got, want) {
			t.Errorf("server resolvers = %v, want %v", got, want)
		}
		servers := run.config.DNS.ProxyServerNameserver
		if want[0] != "1.1.1.1" && (len(servers) != 1 || run.serverResolver == "" || servers[0].Addr != run.serverResolver || servers[0].ProxyAdapter != nil) {
			t.Errorf("expected the run's resolver %q, got %v", run.serverResolver, servers)
		}
	}
}

func TestSessionChange_LosesNoFlow(t *testing.T) {
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			r := newChangeRig(t, pair[0], pair[1])
			r.sniffing = pair[0] != pair[1]
			r.change(t, pair[0], "A")
			device := r.x.tunnel.device
			type answer struct {
				by, from, want string
				err            error
			}
			for i := range changeRounds() {
				previous := []string{"A", "B"}[i%2]
				next, server := pair[(i+1)%2], []string{"B", "A"}[i%2]
				name := fmt.Sprintf("kept-%d.example", i)
				kept, err := r.resolve(name)
				if err != nil {
					t.Fatal(err)
				}

				open := func(dial func(netip.AddrPort) (net.Conn, error), addr netip.Addr, by string) (net.Conn, string) {
					t.Helper()
					conn, err := dial(netip.AddrPortFrom(addr, r.nextPort()))
					if err != nil {
						t.Fatal(err)
					}
					got, from, err := askAnswering(conn, "old")
					if err != nil || got != by {
						_ = conn.Close()
						t.Fatalf("change %d: old flow answered by %q (%v), want %q", i, got, err, by)
					}
					return conn, from
				}
				direct, _ := open(r.dial, changeTestDirect, "direct")
				proxied, _ := open(r.dial, changeTestProxied, previous)
				directUDP, oldPort := open(r.dialUDP, changeTestDirect, "direct")
				proxiedUDP, _ := open(r.dialUDP, changeTestProxied, previous)

				// Send new traffic while the tunnel is still up and both engines
				// are stopped. DNS sends one query, with no retry.
				stopped, release := make(chan struct{}), make(chan struct{})
				changeSteps.set(func(step string, _ int64) {
					if step == "stopped" {
						close(stopped)
						<-release
					}
				})
				before := r.events.checkpoint()
				if got := r.x.engineStart(next, r.request(server)); got != glitchCoreResultSuccess {
					changeSteps.set(nil)
					t.Fatalf("change %d returned %d", i, got)
				}
				select {
				case <-stopped:
				case <-time.After(10 * time.Second):
					close(release)
					changeSteps.set(nil)
					t.Fatal("engine did not stop")
				}
				queued := make(chan answer, 3)
				tcpSent := make(chan struct{})
				for _, dial := range []struct {
					open func(netip.AddrPort) (net.Conn, error)
					dest netip.Addr
					want string
				}{{r.dial, kept, name}, {r.dialUDP, changeTestProxied, changeTestProxied.String()}} {
					go func() {
						conn, err := dial.open(netip.AddrPortFrom(dial.dest, r.nextPort()))
						if dial.dest == kept {
							close(tcpSent)
						}
						if err != nil {
							queued <- answer{err: err}
							return
						}
						defer conn.Close()
						by, from, err := askAnswering(conn, "new")
						queued <- answer{by, from, dial.want, err}
					}()
				}
				newName := fmt.Sprintf("queued-%d.example", i)
				go func() {
					_, err := r.resolve(newName)
					queued <- answer{"dns", newName, newName, err}
				}()
				// The stopped engine cannot answer either queued datagram.
				flowSwitch := &r.x.tunnel.flows
				deadline := time.Now().Add(time.Second)
				buffered := 0
				for buffered < 2 && time.Now().Before(deadline) {
					flowSwitch.mu.Lock()
					buffered = len(flowSwitch.packets)
					flowSwitch.mu.Unlock()
					time.Sleep(time.Millisecond)
				}
				select {
				case <-tcpSent:
				case <-time.After(time.Second):
					t.Errorf("change %d: the TCP dial did not reach the tunnel", i)
				}
				close(release)
				changeSteps.set(nil)
				if buffered != 2 {
					t.Errorf("change %d: held %d datagrams, want 2", i, buffered)
				}
				r.waitForChange(t, before, next)
				r.waitForLink(t)
				for range cap(queued) {
					got := <-queued
					if got.err != nil || got.from != got.want || got.by != "dns" && got.by != server {
						t.Errorf("change %d: queued flow answered by %q for %q (%v)", i, got.by, got.from, got.err)
					}
				}
				if r.x.tunnel.device != device {
					t.Fatal("the tunnel device changed")
				}
				requireChangeClosedTCP(t, direct)
				requireChangeClosedTCP(t, proxied)
				if by, port, err := askAnswering(directUDP, "new"); err != nil || by != "direct" || port == oldPort {
					t.Errorf("change %d: direct UDP got %q from port %s (old %s): %v", i, by, port, oldPort, err)
				}
				if by, _, err := askAnswering(proxiedUDP, "new"); err != nil || by != server {
					t.Errorf("change %d: proxied UDP got %q: %v", i, by, err)
				}
				_ = directUDP.Close()
				_ = proxiedUDP.Close()
			}
		})
	}
}

func TestSessionChange_StopToReady(t *testing.T) {
	const samples = 10
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			r := newChangeRig(t, pair[0], pair[1])
			timings := make(chan time.Duration, samples)
			var started time.Time
			t.Cleanup(func() { changeSteps.set(nil) })
			var waits []time.Duration
			for i := range samples {
				if i > 0 {
					changeSteps.set(nil)
					r.change(t, pair[0], "A")
				}
				// The hook is installed for A to B only.
				changeSteps.set(func(step string, _ int64) {
					if step == "stopping" {
						started = time.Now()
					}
					if step == "switched" {
						timings <- time.Since(started)
					}
				})
				r.change(t, pair[1], "B")
				waits = append(waits, <-timings)
			}
			slices.Sort(waits)
			n := len(waits)
			t.Logf("stop to ready, n=%d: min=%v median=%v max=%v", n, waits[0], (waits[n/2-1]+waits[n/2])/2, waits[n-1])
		})
	}
}
