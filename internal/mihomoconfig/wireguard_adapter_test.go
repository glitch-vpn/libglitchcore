//go:build !no_mihomo

package mihomoconfig

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"golang.org/x/crypto/curve25519"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

const awg2ServerKeys, awg2LinkKeys = "s1=15\ns2=18\ns3=20\ns4=23\nh1=100-200\nh2=300-400\nh3=500-600\nh4=700-800\n",
	"&s1=15&s2=18&s3=20&s4=23&h1=100-200&h2=300-400&h3=500-600&h4=700-800"
const awg3ServerKeys, awg3LinkKeys = awg2ServerKeys + "random_trailers=true\n", awg2LinkKeys + "&randomtrailers=on"

// arrivalLimit leaves room for a handshake that the device sends again after
// five seconds. A packet the tunnel lost never comes.
const arrivalLimit = 30 * time.Second

// One datagram, which nothing sends again, comes out of the tunnel. On one
// processor core mihomo's own raising of the device always comes after it.
func TestTheFirstPacketIntoAWireGuardTunnelArrives(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for version, keys := range map[string][2]string{
		"wireguard":   {"", ""},
		"amneziawg 2": {awg2ServerKeys, awg2LinkKeys},
	} {
		for opener, open := range map[string]func(link string) (C.Proxy, error){
			"past a session": func(link string) (C.Proxy, error) { return OpenProxy(link, "") },
			"a session's": func(link string) (C.Proxy, error) {
				cfg, err := BuildConfig([]string{link}, Inbound{MixedPort: 17890}, Options{}, routing.Profile{})
				if err != nil {
					return nil, err
				}
				return cfg.Proxies[ProxyNames([]string{link})[0]], nil
			},
		} {
			t.Run(version+", "+opener, func(t *testing.T) {
				if version != "wireguard" {
					skipWhereAmneziaWGRaces(t)
				}
				server := newTunnelServer(t, keys[0])
				proxy, err := open(server.link + "&ip=10.8.0.2" + keys[1])
				if err != nil {
					t.Fatal(err)
				}
				defer proxy.Close()
				sendInside(t, proxy, "192.0.2.53:53")
				if _, arrived := server.packetsUpTo("192.0.2.53:53", arrivalLimit); !arrived {
					t.Error("the first packet did not arrive")
				}
			})
		}
	}
}

// The device of AmneziaWG 3 spoils its first packet where it began to wait for
// one before it was given S4: mostly on more than two processor cores, seldom on
// fewer, so there this may pass without the mend but never fails with it.
func TestTheFirstPacketIntoAnAmneziaWG3TunnelArrives(t *testing.T) {
	skipWhereAmneziaWGRaces(t)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(8))
	for range 5 {
		server := newTunnelServer(t, awg3ServerKeys)
		proxy, err := OpenProxy(server.link+"&ip=10.8.0.2"+awg3LinkKeys, "")
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.Close()
		sendInside(t, proxy, "192.0.2.53:53")
		if _, arrived := server.packetsUpTo("192.0.2.53:53", arrivalLimit); !arrived {
			t.Fatal("the first packet did not arrive")
		}
	}
}

// Beside what the flows send, a tunnel carries one empty datagram to nobody,
// however many flows open it, and only where the device can spoil a packet. On
// one processor core it seldom does, so that datagram arrives from one of the
// tunnels opened in turn.
func TestOneEmptyDatagramGoesBeforeAnAmneziaWG3TunnelWithS4(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for name, c := range map[string]struct{ serverKeys, link, flow, last, nobody string }{
		"amneziawg 3 with S4":            {awg3ServerKeys, "&ip=10.8.0.2" + awg3LinkKeys, "192.0.2.53:53", "192.0.2.54:53", "192.0.2.1:9, empty"},
		"amneziawg 3 with S4, IPv6 only": {awg3ServerKeys, "&ip=fd00::2" + awg3LinkKeys, "[2001:db8::53]:53", "[2001:db8::54]:53", "[2001:db8::1]:9, empty"},
		"amneziawg 3 without S4":         {"random_trailers=true\n", "&ip=10.8.0.2&randomtrailers=on", "192.0.2.53:53", "192.0.2.54:53", ""},
		"amneziawg 2 with S4":            {awg2ServerKeys, "&ip=10.8.0.2" + awg2LinkKeys, "192.0.2.53:53", "192.0.2.54:53", ""},
		"wireguard":                      {"", "&ip=10.8.0.2", "192.0.2.53:53", "192.0.2.54:53", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if name != "wireguard" {
				skipWhereAmneziaWGRaces(t)
			}
			const flows = 6
			want := map[string]int{c.flow: flows, c.last: 1}
			if c.nobody != "" {
				want[c.nobody] = 1
			}
			for range 20 {
				server := newTunnelServer(t, c.serverKeys)
				proxy, err := OpenProxy(server.link+c.link, "")
				if err != nil {
					t.Fatal(err)
				}
				defer proxy.Close()
				var opened sync.WaitGroup
				for range flows {
					opened.Go(func() { sendInside(t, proxy, c.flow) })
				}
				opened.Wait()
				sendInside(t, proxy, c.last)
				got, _ := server.packetsUpTo(c.last, arrivalLimit)
				spoiled := c.nobody != "" && got[c.nobody] == 0
				if spoiled {
					got[c.nobody] = 1
				}
				if !maps.Equal(got, want) {
					t.Fatalf("the tunnel carried %v, want %v", got, want)
				}
				if !spoiled {
					return
				}
			}
			t.Error("no empty datagram came out of 20 tunnels")
		})
	}
}

// With a keepalive the device greets its server while it comes up, and has no
// limit of its own for a hop that does not answer.
func TestAWireGuardDialBehindASilentHopEndsWithItsContext(t *testing.T) {
	proxy, hop := wireGuardBehindASilentHop(t)
	defer proxy.Close()
	raising, leave := context.WithCancel(context.Background())
	defer leave()
	first := dialInside(raising, proxy)
	ending(t, "the wait for the hop", hop.called)
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		if err := ending(t, "the dial", dialInside(ctx, proxy)); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a dial behind a hop that does not answer ended with %v, want its own deadline", err)
		}
	}
	select {
	case err := <-first:
		t.Fatalf("the first dial ended before its context, with %v", err)
	default:
	}
	leave()
	if err := ending(t, "the first dial", first); !errors.Is(err, context.Canceled) {
		t.Errorf("the first dial ended with %v, want its own cancellation", err)
	}
}

func TestClosingAWireGuardOutboundEndsTheDialThatRaisesIt(t *testing.T) {
	proxy, hop := wireGuardBehindASilentHop(t)
	dial := dialInside(context.Background(), proxy)
	ending(t, "the wait for the hop", hop.called)
	closed := make(chan error, 1)
	go func() { closed <- proxy.Close() }()
	_ = ending(t, "the close", closed)
	_ = ending(t, "the dial", dial)
	if err := ending(t, "the next dial", dialInside(context.Background(), proxy)); err == nil {
		t.Error("dialed after the close")
	}
}

func ending[T any](t *testing.T, what string, done <-chan T) (result T) {
	t.Helper()
	select {
	case result = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal(what + " did not end")
	}
	return result
}

// Another shape of mihomo's outbound is an error of the dial, never a panic.
func TestAWireGuardOutboundWithoutItsDeviceIsAnError(t *testing.T) {
	made, err := parseProxy(map[string]any{"name": "p", "type": "wireguard", "server": "192.0.2.1", "port": 51820,
		"ip": "10.8.0.2", "private-key": wgPrivateKey, "public-key": wgPublicKey, "udp": true})
	if err != nil {
		t.Fatal(err)
	}
	defer made.Close()
	for name, proxy := range map[string]C.ProxyAdapter{
		"another outbound":      outbound.NewDirect(),
		"another wrapper":       struct{ C.ProxyAdapter }{outbound.NewDirect()},
		"a wrapper of another":  &struct{ C.ProxyAdapter }{outbound.NewDirect()},
		"none":                  nil,
		"a device not made yet": made.Adapter().(*wireGuardAdapter).ProxyAdapter,
	} {
		if device, err := wireGuardDevice(proxy); err == nil || device != nil {
			t.Errorf("%s: %v, %v", name, device, err)
		}
	}
	if err := raiseBeforeUse(struct{ C.Proxy }{made}, nil); err == nil {
		t.Error("took a proxy of another type")
	}
}

func dialInside(ctx context.Context, proxy C.Proxy) <-chan error {
	done := make(chan error, 1)
	go func() {
		flow, err := proxy.ListenPacketContext(ctx, insideMetadata("192.0.2.53:53"))
		if err == nil {
			_ = flow.Close()
		}
		done <- err
	}()
	return done
}

func insideMetadata(target string) *C.Metadata {
	to := netip.MustParseAddrPort(target)
	return &C.Metadata{NetWork: C.UDP, DstIP: to.Addr(), DstPort: to.Port()}
}

func sendInside(t *testing.T, proxy C.Proxy, target string) {
	t.Helper()
	flow, err := proxy.ListenPacketContext(t.Context(), insideMetadata(target))
	if err != nil {
		t.Error(err)
		return
	}
	t.Cleanup(func() { _ = flow.Close() })
	if _, err := flow.WriteTo([]byte("question"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(target))); err != nil {
		t.Error(err)
	}
}

// silentHop takes a dial and holds it until its context ends.
type silentHop struct {
	called chan struct{}
	once   sync.Once
}

func (h *silentHop) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	h.once.Do(func() { close(h.called) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func (h *silentHop) ListenPacket(ctx context.Context, _, _ string, _ netip.AddrPort) (net.PacketConn, error) {
	_, err := h.DialContext(ctx, "", "")
	return nil, err
}

func wireGuardBehindASilentHop(t *testing.T) (C.Proxy, *silentHop) {
	t.Helper()
	hop := &silentHop{called: make(chan struct{})}
	proxy, err := parseAdapter(map[string]any{"name": "p", "type": "wireguard", "server": "192.0.2.1", "port": 51820,
		"ip": "10.8.0.2", "private-key": wgPrivateKey, "public-key": wgPublicKey, "udp": true, "persistent-keepalive": 25,
		"ip-stack": map[string]any{"mode": "gvisor"}}, hop)
	if err != nil {
		t.Fatal(err)
	}
	return proxy, hop
}

// tunnelServer is a WireGuard or AmneziaWG peer that shows what comes out of
// the tunnel and answers nothing inside it.
type tunnelServer struct {
	link    string
	packets chan string
	closed  chan struct{}
	once    sync.Once
}

func newTunnelServer(t *testing.T, settings string) *tunnelServer {
	t.Helper()
	key := func(fill byte) (private, public []byte) {
		private = []byte(strings.Repeat(string(rune(fill)), 32))
		public, err := curve25519.X25519(private, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		return private, public
	}
	private, public := key(8)
	clientPrivate, clientPublic := key(16)
	server := &tunnelServer{packets: make(chan string, 64), closed: make(chan struct{})}
	peer := device.NewDevice(server, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(peer.Close)
	if err := peer.IpcSet(fmt.Sprintf("private_key=%s\n%spublic_key=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		hex.EncodeToString(private), settings, hex.EncodeToString(clientPublic))); err != nil {
		t.Fatal(err)
	}
	if err := peer.Up(); err != nil {
		t.Fatal(err)
	}
	state, err := peer.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	base64Key := func(key []byte) string { return url.QueryEscape(base64.StdEncoding.EncodeToString(key)) }
	server.link = fmt.Sprintf("wg://127.0.0.1:%s?pk=%s&pub=%s", regexp.MustCompile(`listen_port=(\d+)`).FindStringSubmatch(state)[1],
		base64Key(clientPrivate), base64Key(public))
	return server
}

// packetsUpTo counts the datagrams that come out of the tunnel by where they go,
// until one to last arrives.
func (s *tunnelServer) packetsUpTo(last string, limit time.Duration) (counts map[string]int, arrived bool) {
	counts = map[string]int{}
	timeout := time.After(limit)
	for {
		select {
		case target := <-s.packets:
			counts[target]++
			if target == last {
				return counts, true
			}
		case <-timeout:
			return counts, false
		}
	}
}

func (s *tunnelServer) Write(packets [][]byte, offset int) (int, error) {
	for _, packet := range packets {
		packet = packet[offset:]
		address, transport := packet[16:20], packet[20:]
		if packet[0]>>4 == 6 {
			address, transport = packet[24:40], packet[40:]
		}
		to, _ := netip.AddrFromSlice(address)
		target := netip.AddrPortFrom(to, binary.BigEndian.Uint16(transport[2:])).String()
		if binary.BigEndian.Uint16(transport[4:]) == 8 { // the UDP header alone
			target += ", empty"
		}
		s.packets <- target
	}
	return len(packets), nil
}

func (s *tunnelServer) Read([][]byte, []int, int) (int, error) {
	<-s.closed
	return 0, os.ErrClosed
}

func (s *tunnelServer) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *tunnelServer) File() *os.File        { return nil }
func (s *tunnelServer) MTU() (int, error)     { return 1420, nil }
func (s *tunnelServer) Name() (string, error) { return "server", nil }
func (s *tunnelServer) BatchSize() int        { return 1 }

// Events has none to tell: a nil channel would hold the device's reader for good.
func (s *tunnelServer) Events() <-chan tun.Event {
	events := make(chan tun.Event)
	close(events)
	return events
}
