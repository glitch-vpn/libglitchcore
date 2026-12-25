//go:build !no_mihomo

package core

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/resolver"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/transport/socks5"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// openFlows dials one flow through each outbound of config for the run's user.
func openFlows(t *testing.T, config *mihomoCfg.Config) map[string]C.Conn {
	t.Helper()
	flows := map[string]C.Conn{}
	for name, proxy := range config.Proxies {
		flow, err := proxy.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1"), DstIP: netip.MustParseAddr("203.0.113.7"), DstPort: 443})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		flows[name] = flow
	}
	return flows
}

func closedFlow(flow C.Conn) bool {
	_, err := flow.Write([]byte("x"))
	return err != nil
}

// pipeOutbound carries every flow over a pipe nobody reads past its close.
type pipeOutbound struct{ *outbound.Base }

func newPipeOutbound(name string, kind C.AdapterType) C.Proxy {
	return adapter.NewProxy(pipeOutbound{outbound.NewBase(outbound.BaseOption{Name: name, Type: kind})})
}

func (p pipeOutbound) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	here, there := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, there) }()
	return outbound.NewConn(here, p), nil
}

func everyLeaf() *mihomoCfg.Config {
	return &mihomoCfg.Config{Proxies: map[string]C.Proxy{
		"DIRECT":  newPipeOutbound("DIRECT", C.Direct),
		"REJECT":  newPipeOutbound("REJECT", C.Reject),
		"proxy-0": newPipeOutbound("proxy-0", C.Vless),
		"rt-a":    newPipeOutbound("rt-a", C.Vless),
		"rg-b-0":  newPipeOutbound("rg-b-0", C.Trojan),
	}}
}

// runningMihomo is the run mihomo holds a config of, with every kind of outbound,
// whose next config is made of raw.
func runningMihomo(t *testing.T, raw string) *mihomoRun {
	t.Helper()
	run := newMihomoRun(&engineSession{})
	run.home, run.config = mihomoHomeDir, everyLeaf()
	run.raw, _ = mihomoCfg.UnmarshalRawConfig([]byte(raw))
	run.followOutbounds(run.config)
	mihomoRuns = run
	t.Cleanup(func() { mihomoRuns = nil })
	return run
}

// mieru's client spends up to a second on the end of each flow, and a dead link
// gives it no way to end one sooner.
func TestMieru_ResetAndStopArePrompt(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	for _, transport := range []string{"TCP", "UDP"} {
		t.Run(transport, func(t *testing.T) {
			port, err := loopbackport.Pick()
			if err != nil {
				t.Fatal(err)
			}
			peer, err := inbound.NewMieru(&inbound.MieruOption{
				BaseOption: inbound.BaseOption{NameStr: "peer", Listen: "127.0.0.1", Port: strconv.Itoa(port)},
				Transport:  transport, Users: map[string]string{"alice": "pw"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := peer.Listen(answeringTunnel{}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { go func() { _ = peer.Close() }() })

			links := []string{fmt.Sprintf("mierus://alice:pw@127.0.0.1?profile=test&multiplexing=MULTIPLEXING_HIGH&port=%d&protocol=%s", port, transport)}
			run := runningMihomo(t, mihomoTeardownConfig)
			run.raw, err = mihomoconfig.BuildRawConfig(links, mihomoconfig.Inbound{MixedPort: 7890}, mihomoconfig.Options{}, routing.Profile{})
			if err != nil {
				t.Fatal(err)
			}
			run.exit = mihomoconfig.ProxyNames(links)
			if run.config, err = run.parse(); err != nil {
				t.Fatal(err)
			}
			dial := func(exit C.Proxy) (C.Conn, error) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				return exit.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1"), Host: "target.test", DstPort: 80})
			}
			open := func() {
				for range 20 {
					conn, err := dial(run.config.Proxies[run.exit[0]])
					if err != nil {
						t.Fatal(err)
					}
					if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
						t.Fatal(err)
					}
				}
			}
			prompt := func(what string, end func()) {
				started := time.Now()
				end()
				if took := time.Since(started); took > time.Second {
					t.Errorf("%s with 20 flows took %v", what, took)
				}
			}
			open()
			if down, _ := run.carried.byExit(); down != 20 {
				t.Errorf("%d bytes counted as the exit's, want 20", down)
			}
			before := run.config.Proxies[run.exit[0]]
			prompt("a reset", run.resetConnections)
			if _, err := dial(before); err == nil {
				t.Error("the exit from before the reset dials")
			}
			open()
			prompt("a stop", run.close)
		})
	}
}

// answeringTunnel sends each connection a byte and holds it.
type answeringTunnel struct{ C.Tunnel }

func (answeringTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) {
	_, _ = conn.Write([]byte("x"))
	_, _ = io.Copy(io.Discard, conn)
	_ = conn.Close()
}

// A direct flow and a reject stay up across a reset. A flow to a server is
// closed: a pool member's, a routing-tier server's and a group's member's, and
// one whose dial comes back only after the reset.
func TestMihomoResetClosesServerFlowsOnly(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	run := runningMihomo(t, mihomoTeardownConfig)
	config := run.config
	flows := openFlows(t, config)
	closing := &closeWatch{Proxy: config.Proxies["rt-a"]}
	closing.closed = func() { closing.flowWasOpen = !closedFlow(flows["rt-a"]) }
	config.Proxies["watched"] = closing

	run.resetConnections()

	if closing.flowWasOpen {
		t.Error("an outbound was closed before its flows")
	}
	for name, flow := range flows {
		toServer := name != "DIRECT" && name != "REJECT"
		if closedFlow(flow) != toServer {
			t.Errorf("%s closed = %v, want %v", name, !toServer, toServer)
		}
		_ = flow.Close()
	}
	if _, err := config.Proxies["rt-a"].DialContext(t.Context(), &C.Metadata{Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1")}); !errors.Is(err, errSessionEnded) {
		t.Errorf("a dial the reset overtook = %v, want it refused", err)
	}
}

type closeWatch struct {
	C.Proxy
	closed      func()
	flowWasOpen bool
}

func (w *closeWatch) Close() error { w.closed(); return nil }

// A pool checks its members while mihomo still applies the config.
func TestMihomoPoolsStartWithNamesHidden(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	run := runningMihomo(t, mihomoTeardownConfig)
	run.raw.DNS.Enable, run.raw.DNS.NameServer = true, []string{"127.0.0.1"}
	var err error
	if run.config, err = run.parse(); err != nil {
		t.Fatal(err)
	}
	var first any
	run.config.Providers = map[string]P.ProxyProvider{"pool": startWatch{started: func() { first = resolver.ProxyServerHostResolver }}}
	run.apply(true)
	if first == nil || reflect.TypeOf(first) != reflect.TypeOf(mihomoconfig.HideNames(resolver.DefaultResolver)) {
		t.Errorf("the first check asks %T", first)
	}
}

type startWatch struct {
	P.ProxyProvider
	started func()
}

func (startWatch) Name() string               { return "pool" }
func (startWatch) VehicleType() P.VehicleType { return P.Compatible }
func (startWatch) Type() P.ProviderType       { return P.Proxy }
func (w startWatch) Initial() error           { w.started(); return nil }

// A stop is answered while another session's config is made: the reset it waits
// for gives up.
func TestMihomoReset_GivesWayToAStopWhileAConfigIsMade(t *testing.T) {
	run := runningMihomo(t, mihomoTeardownConfig)
	mihomoParseMu.Lock()
	defer mihomoParseMu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); run.resetConnections() }()
	time.Sleep(20 * time.Millisecond)
	run.session.over.Store(true)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the reset waits for the config")
	}
}

// probedServer is a SOCKS5 server that answers a pool's check itself.
func probedServer(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, _, _, err := socks5.ServerHandshake(conn, nil); err != nil {
					return
				}
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n")
				}
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestMihomoResetKeepsPoolMembersNamedByHostAlive(t *testing.T) {
	skipWhereMihomoRaces(t)
	t.Cleanup(func() { applyGeoAssetsDir("") })
	const probe = "http://probe.test/check"
	s := &engineSession{x: new(CoreController), engine: "mihomo", opts: engineOpts{geoAssetsDir: mihomoSessionHome(t), probeURL: probe}}
	s.opts.routing.DisableIPv6 = true
	s.opts.dns.DisableIPv6 = true
	s.links = []string{"hysteria2://secret@a.test:443#a", "hysteria2://secret@b.test:443#b"}
	run := newMihomoRun(s)
	defer run.close()
	run.inbound = mihomoTunnelInbound(&s.opts.dns, false)
	if err := run.build(); err != nil {
		t.Fatal(err)
	}
	port := probedServer(t)
	for i, member := range run.raw.Proxy {
		run.raw.Proxy[i] = map[string]any{"name": member["name"], "type": "socks5", "server": member["server"], "port": port}
	}
	names, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	answering := &D.Server{PacketConn: names, Handler: D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
		reply := new(D.Msg).SetReply(q)
		if q.Question[0].Qtype == D.TypeA {
			rr, _ := D.NewRR(q.Question[0].Name + " 60 IN A 127.0.0.1")
			reply.Answer = []D.RR{rr}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = answering.ActivateAndServe() }()
	t.Cleanup(func() { _ = names.Close() })
	run.raw.DNS.ProxyServerNameserver = []string{names.LocalAddr().String()}
	// The config built above names the real servers and resolvers. Only one made
	// of the edited settings may run.
	mihomoParseMu.Lock()
	run.config, err = run.parse()
	mihomoParseMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	run.begin(nil)

	for range 3 {
		run.resetConnections()
		for _, name := range run.exit {
			member := run.config.Proxies[name]
			waitFor(t, "the check of "+name, func() bool { return len(member.ExtraDelayHistories()[probe].History) > 0 })
			if !member.AliveForTestUrl(probe) {
				t.Errorf("%s answers and is taken for dead after a reset", name)
			}
		}
	}
}

func TestMihomoResetParseErrorDoesNotSuspend(t *testing.T) {
	mihomoTunnel.OnRunning()
	t.Cleanup(func() { mihomoTunnel.OnRunning() })
	run := runningMihomo(t, "rules: [NO-SUCH-RULE]")
	config := run.config
	flows := openFlows(t, config)

	run.resetConnections()

	if mihomoTunnel.Status() != mihomoTunnel.Running {
		t.Fatalf("tunnel status %s after a parse error", mihomoTunnel.Status())
	}
	for name, flow := range flows {
		if closedFlow(flow) {
			t.Errorf("%s was closed for a config that did not parse", name)
		}
		_ = flow.Close()
	}
}
