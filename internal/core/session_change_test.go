//go:build with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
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
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
	tun "github.com/metacubex/sing-tun"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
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

func (e redirectedXray) prepare(_ *CoreController, s *engineSession) (engineRun, error) {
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
	run, err := s.startXray(res)
	if err != nil {
		return nil, err
	}
	return run, run.buildFlows()
}

type redirectedMihomo struct {
	mihomoEngine
	to net.Addr
}

func (e redirectedMihomo) prepare(x *CoreController, s *engineSession) (engineRun, error) {
	run, err := e.mihomoEngine.prepare(x, s)
	if err == nil {
		followed := run.(*mihomoRun).config.Proxies["DIRECT"].(*adapter.Proxy).ProxyAdapter.(*followedOutbound)
		followed.ProxyAdapter = redirectedOutbound{followed.ProxyAdapter, addrPortOf(e.to)}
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
}

// sessionEvents are the events a client hears of sessions, in order: a
// lifecycle code as its number, the others by name.
type sessionEvents struct {
	mu   sync.Mutex
	seen []string
	// on is called with each, outside the lock.
	on func(event string)
}

func (e *sessionEvents) take(code int32, message string) {
	var event string
	switch {
	case code >= EngineConnecting && code <= EngineStopRejectedNotRunning, code == StatsError:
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
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.seen)
}

func (e *sessionEvents) forget() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seen = nil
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

func shortDrain(t *testing.T, drain time.Duration) {
	t.Helper()
	previous := sessionDrain
	sessionDrain = drain
	t.Cleanup(func() { sessionDrain = previous })
}

// newChangeRig starts the first of engines, which are the ones the test uses.
func newChangeRig(t *testing.T, engines ...string) *changeRig {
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
	r.apps = tunApps(t, appSide)
	return r
}

func (r *changeRig) request(server string) EngineStartRequest {
	return EngineStartRequest{
		Config:    r.servers[server],
		DNSConfig: &dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"127.0.0.1:1"}},
		Opts: map[string]string{
			sessionSwapOption:   "1",
			"geoAssetsDir":      r.home,
			"resolveExternalIp": "0",
			"probeUrl":          "http://127.0.0.1:1/",
			"routingMode":       "proxy-all",
			"sniffing":          strconv.FormatBool(r.sniffing),
			"routingTiers":      `[{"direct":["` + changeTestDirect.String() + `/32"]}]`,
		},
	}
}

// change asks for the server on the engine and waits until it has it.
func (r *changeRig) change(t *testing.T, engine, server string) {
	t.Helper()
	before := len(r.events.all())
	if result := r.x.engineStart(engine, r.request(server)); result != glitchCoreResultSuccess {
		t.Fatalf("change to %s = %d", engine, result)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
		for _, event := range r.events.all()[before:] {
			if strings.HasPrefix(event, swapSwitched) {
				return
			}
			if strings.HasPrefix(event, swapFailed) {
				t.Fatalf("the change to %s failed: %v", engine, r.events.all()[before:])
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the change to %s did not end: %v", engine, r.events.all()[before:])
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

// load keeps apps busy until it is stopped: each new connection, each new
// socket's datagram and each single query has to be answered, by a server.
type load struct {
	stop   chan struct{}
	wg     sync.WaitGroup
	mu     sync.Mutex
	done   map[string]int
	failed []string
}

func (r *changeRig) startLoad() *load {
	l := &load{stop: make(chan struct{}), done: map[string]int{}}
	byServer := func(open func(netip.AddrPort) (net.Conn, error)) func(int) error {
		return func(int) error {
			conn, err := open(netip.AddrPortFrom(changeTestProxied, r.nextPort()))
			if err != nil {
				return fmt.Errorf("dial: %w", err)
			}
			defer conn.Close()
			server, host, err := askAnswering(conn, "hello")
			if err == nil && (server != "A" && server != "B" || host != changeTestProxied.String()) {
				err = fmt.Errorf("%q answered for %q", server, host)
			}
			return err
		}
	}
	for what, flow := range map[string]struct {
		workers int
		open    func(i int) error
	}{
		"TCP": {5, byServer(r.dial)},
		"UDP": {3, byServer(r.dialUDP)},
		"DNS": {3, func(i int) error { _, err := r.resolve(fmt.Sprintf("load-%d.example", i)); return err }},
	} {
		for worker := range flow.workers {
			l.wg.Add(1)
			go func() {
				defer l.wg.Done()
				for i := worker; ; i += flow.workers {
					select {
					case <-l.stop:
						return
					default:
					}
					err := flow.open(i)
					l.mu.Lock()
					if err != nil {
						l.failed = append(l.failed, what+": "+err.Error())
					} else {
						l.done[what]++
					}
					l.mu.Unlock()
					time.Sleep(5 * time.Millisecond)
				}
			}()
		}
	}
	return l
}

func (l *load) requireNoneLost(t *testing.T) {
	t.Helper()
	close(l.stop)
	l.wg.Wait()
	t.Logf("answered: %v", l.done)
	if len(l.failed) > 0 {
		t.Errorf("%d flows were lost, the first: %s", len(l.failed), l.failed[0])
	}
	for _, what := range []string{"TCP", "UDP", "DNS"} {
		if l.done[what] == 0 {
			t.Errorf("no %s flow ran at all", what)
		}
	}
}

// hold keeps one open direct connection or socket talking until the test ends,
// and says whether it was ever not answered, or carried by another socket.
func hold(t *testing.T, conn net.Conn) (broken func() error) {
	t.Helper()
	stop, ended := make(chan struct{}), make(chan struct{})
	var failure atomic.Value
	go func() {
		defer close(ended)
		socket := ""
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(3 * time.Millisecond):
			}
			by, from, err := askAnswering(conn, strconv.Itoa(i))
			if i == 0 {
				socket = from
			}
			if err != nil || by != "direct" || from != socket {
				failure.Store(fmt.Errorf("after %d answers: %q to port %s, at first %s (%v)", i, by, from, socket, err))
				return
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close() })
	return func() error {
		close(stop)
		<-ended
		err, _ := failure.Load().(error)
		return err
	}
}

// A hundred changes of each kind, under new connections, new sockets and single
// queries: not one is lost and none leaves outside the servers. A direct
// connection and a direct socket that were open before the first one go on to
// the end, an address an app kept still names its site, and a connection to a
// server is closed once the session that opened it has drained.
func TestSessionChange_LosesNoFlow(t *testing.T) {
	for _, pair := range [][2]string{{"xray", "xray"}, {"xray", "mihomo"}, {"mihomo", "xray"}, {"mihomo", "mihomo"}} {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			shortDrain(t, 300*time.Millisecond)
			r := newChangeRig(t, pair[0], pair[1])
			r.sniffing = pair[0] != pair[1]
			r.change(t, pair[0], "A") // the direct outbounds reach the test's host from here on
			direct, err := r.dial(netip.AddrPortFrom(changeTestDirect, 9000))
			if err != nil {
				t.Fatal(err)
			}
			directSocket, err := r.dialUDP(netip.AddrPortFrom(changeTestDirect, 9000))
			if err != nil {
				t.Fatal(err)
			}
			directBroken, socketBroken := hold(t, direct), hold(t, directSocket)
			l := r.startLoad()
			for i := range 100 {
				name := fmt.Sprintf("kept-%d.example", i)
				kept, err := r.resolve(name)
				if err != nil {
					t.Fatal(err)
				}
				toServer, err := r.dial(netip.AddrPortFrom(changeTestProxied, r.nextPort()))
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := askAnswering(toServer, "open"); err != nil {
					t.Fatal(err)
				}

				next, server := pair[(i+1)%2], []string{"B", "A"}[i%2]
				r.change(t, next, server)

				conn, err := r.dial(netip.AddrPortFrom(kept, r.nextPort()))
				if err != nil {
					t.Fatal(err)
				}
				if by, host, err := askAnswering(conn, "x"); err != nil || by != server || host != name {
					t.Fatalf("change %d: the kept address reached %q at %q (%v), want %q at %q", i, host, by, err, name, server)
				}
				_ = conn.Close()
				if i%10 == 0 {
					_ = toServer.SetReadDeadline(time.Now().Add(5 * time.Second))
					if _, err := toServer.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
						t.Errorf("change %d: a connection to the server before stands after the drain (%v)", i, err)
					}
				}
				_ = toServer.Close()
			}
			l.requireNoneLost(t)
			if err := directBroken(); err != nil {
				t.Errorf("the direct connection: %v", err)
			}
			if err := socketBroken(); err != nil {
				t.Errorf("the direct socket: %v", err)
			}
		})
	}
}
