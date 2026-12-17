//go:build with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip/link/pipe"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	tun "github.com/metacubex/sing-tun"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
)

// startTunnelSession runs a whole session of engine over a pipe standing for the
// adapter, to a server that names what it was asked for.
func startTunnelSession(t *testing.T, engine string) (x *CoreController, links []string, apps *stack.Stack, asked chan string) {
	t.Helper()
	return startTunnelOver(t, engine, engineOpts{
		dns:      dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"127.0.0.1:1"}},
		probeURL: "http://127.0.0.1:1/",
	})
}

// startTunnelOver is startTunnelSession on the session's own options.
func startTunnelOver(t *testing.T, engine string, options engineOpts) (x *CoreController, links []string, apps *stack.Stack, asked chan string) {
	t.Helper()
	coreSide, appSide := pipe.New("", "", tunTestMTU)
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) { return &pipeTun{ep: coreSide}, nil })
	port, asked := namingSocks(t)
	links = []string{"socks5://" + netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()}
	if options.probeURL == "" {
		options.probeURL = "http://127.0.0.1:1/"
	}
	var err error
	switch engine {
	case "xray":
		x = newXraySessionController(t)
		platform := &tunCopy{fd: -1}
		if runtime.GOOS != "windows" { // xray makes no adapter of its own there
			stand, openErr := os.Open(os.DevNull)
			if openErr != nil {
				t.Fatal(openErr)
			}
			t.Cleanup(func() { _ = stand.Close() })
			platform.fd = int(stand.Fd())
		}
		err = startOnly(x, "xray", links, platform, options, x.sessionGen.Load())
	case "mihomo":
		skipWhereMihomoRaces(t)
		x = newMihomoSessionController(t)
		t.Cleanup(func() { applyGeoAssetsDir("") })
		options.geoAssetsDir = mihomoSessionHome(t)
		err = startOnly(x, "mihomo", links, &tunCopy{fd: -1}, options, x.sessionGen.Load())
	}
	if err != nil {
		t.Fatal(err)
	}
	return x, links, tunApps(t, appSide), asked
}

// askFakeIP asks the resolver at the far end of conn for the name's address.
func askFakeIP(t *testing.T, conn net.Conn, name string) netip.Addr {
	t.Helper()
	exchange := &D.Conn{Conn: conn}
	query := new(D.Msg)
	query.SetQuestion(name+".", D.TypeA)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := exchange.WriteMsg(query); err != nil {
		t.Fatal(err)
	}
	answer, err := exchange.ReadMsg()
	if err != nil || len(answer.Answer) == 0 {
		t.Fatalf("resolve %s: %v, %v", name, answer, err)
	}
	address, _ := netip.AddrFromSlice(answer.Answer[0].(*D.A).A.To4())
	return address
}

// requireTunnelCarries: a query to any resolver is answered with a fake
// address, over UDP and TCP, and what is sent to that address goes to the
// server by name.
func requireTunnelCarries(t *testing.T, apps *stack.Stack, asked <-chan string, name string) {
	t.Helper()
	fake := askFakeIP(t, dialTunUDP(t, apps, netip.AddrPortFrom(tunnelPrefix4.Addr().Next(), 53)), name)
	if known, ok := fakeAddressName(fake); !ok || known != name {
		t.Fatalf("%s is at %s, which is no fake address of it", name, fake)
	}
	query, err := dialTunTCP(t, apps, netip.MustParseAddrPort("9.9.9.9:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer query.Close()
	if again := askFakeIP(t, query, name); again != fake {
		t.Errorf("%s is at %s over TCP, at %s over UDP", name, again, fake)
	}
	conn, err := dialTunTCP(t, apps, netip.AddrPortFrom(fake, 443))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	requireAsked(t, asked, "tcp:"+name)
	if _, err := dialTunUDP(t, apps, netip.AddrPortFrom(tunTestDest, 5000)).Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	requireAsked(t, asked, "udp:"+tunTestDest.String())
}

func TestTunnel_CarriesTheFlowsOfEitherEngine(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			_, _, apps, asked := startTunnelSession(t, engine)
			requireTunnelCarries(t, apps, asked, "site.example")
		})
	}
}

// A session that brings no resolvers of its own still answers a query sent to
// the address the adapter is given for its DNS. mihomo takes whatever address
// the query names; xray does once it has resolvers to answer with.
func TestTunnel_AnswersItsOwnResolverWithNoResolvers(t *testing.T) {
	const name = "pinned.example"
	want := netip.MustParseAddr("192.0.2.55")
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			_, _, apps, _ := startTunnelOver(t, engine, engineOpts{
				dns:      dnsconfig.Config{Hosts: map[string][]string{name: {want.String()}}},
				probeURL: "http://127.0.0.1:1/",
			})
			got := askFakeIP(t, dialTunUDP(t, apps, netip.AddrPortFrom(tunnelPrefix4.Addr().Next(), 53)), name)
			if got != want {
				t.Fatalf("%s is at %s, want %s", name, got, want)
			}
		})
	}
}

// A name's IPv6 address is given whenever the session has IPv6, by either
// engine and from its first query on, also on a machine with IPv4 alone, as
// CI's Linux runner is.
func TestTunnel_GivesANamesIPv6AddressWhateverTheMachineHas(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			_, _, apps, _ := startTunnelSession(t, engine)
			exchange := &D.Conn{Conn: dialTunUDP(t, apps, netip.AddrPortFrom(tunnelPrefix4.Addr().Next(), 53))}
			query := new(D.Msg)
			query.SetQuestion("site.example.", D.TypeAAAA)
			_ = exchange.SetDeadline(time.Now().Add(5 * time.Second))
			if err := exchange.WriteMsg(query); err != nil {
				t.Fatal(err)
			}
			answer, err := exchange.ReadMsg()
			if err != nil || len(answer.Answer) != 1 {
				t.Fatalf("the AAAA answer = %v, %v, want one fake address", answer, err)
			}
			if address, _ := netip.AddrFromSlice(answer.Answer[0].(*D.AAAA).AAAA); !fakeIPv6Pools.Contains(address) {
				t.Errorf("the AAAA answer is %s, want one of the fake pools'", address)
			}
		})
	}
}

// A reset of mihomo's server connections replaces its outbounds and leaves the
// tunnel as it stands.
func TestMihomoReset_KeepsTheTunnel(t *testing.T) {
	x, links, apps, asked := startTunnelSession(t, "mihomo")
	standing := x.tunnel
	target := mihomoconfig.Target(links)
	old, _ := mihomoProxy(target)
	x.requestServerConnectionReset()
	waitFor(t, "fresh outbounds", func() bool {
		fresh, ok := mihomoProxy(target)
		return ok && fresh != old
	})
	if x.tunnel != standing {
		t.Fatal("the reset replaced the tunnel")
	}
	requireTunnelCarries(t, apps, asked, "after-reset.example")
}

// mihomo's own sockets leave beside the tunnel for as long as it stands: each
// is bound to the interface that leads to its address, and mihomo forgets the
// connections to its resolvers when the default one changes.
func TestMihomoTunnel_DialsBesideItWhileItStands(t *testing.T) {
	x, _, _, _ := startTunnelSession(t, "mihomo")
	finder := dialer.DefaultInterfaceFinder.Load()
	if finder == nil {
		t.Fatal("mihomo binds its sockets to nothing")
	}
	destination := netip.MustParseAddr("203.0.113.7")
	if want, err := x.tunnel.outside.interfaceTo(destination); err == nil && finder.FindInterfaceName(destination) != want {
		t.Errorf("%s is dialed by %q, want %q", destination, finder.FindInterfaceName(destination), want)
	}
	if name := finder.FindInterfaceName(netip.MustParseAddr("127.0.0.1")); name != "" {
		t.Errorf("a loopback address is dialed by %q, want no interface", name)
	}

	// A new adapter is no change of the default one, and a socket bound to it
	// is refused while mihomo goes by the list it read before.
	read, err := iface.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if err := (announcingFinder{x.tunnel.outside.interfaces, x.tunnel.outside}).Update(); err != nil {
		t.Fatal(err)
	}
	if again, err := iface.Interfaces(); err != nil || reflect.ValueOf(again).Pointer() == reflect.ValueOf(read).Pointer() {
		t.Errorf("a change of the network left mihomo the interfaces it read before (%v)", err)
	}

	reset := make(chan struct{}, 4)
	resolver.DefaultResolver = resetRecorder{resolver.DefaultResolver, reset}
	x.tunnel.outside.defaultChanged(nil, 0)
	select {
	case <-reset:
	case <-time.After(5 * time.Second):
		t.Error("a change of the default interface left the resolver's connections")
	}

	x.closeCurrent()
	if x.tunnel != nil || dialer.DefaultInterfaceFinder.Load() != nil {
		t.Error("the ended session keeps the tunnel or the way round it")
	}
	requireAdapterFree(t)
}

type resetRecorder struct {
	resolver.Resolver
	reset chan struct{}
}

func (r resetRecorder) ResetConnection() {
	r.reset <- struct{}{}
	r.Resolver.ResetConnection()
}

// A device that does not open fails the start with its own reason, and the
// session leaves nothing behind.
func TestMihomoStart_SaysWhyTheTunnelDidNotOpen(t *testing.T) {
	skipWhereMihomoRaces(t)
	noDevice := errors.New("no such device")
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) { return nil, noDevice })
	x := newMihomoSessionController(t)
	t.Cleanup(func() { applyGeoAssetsDir("") })
	err := startOnly(x, "mihomo", []string{mihomoSessionTestLink}, &tunCopy{fd: -1}, engineOpts{geoAssetsDir: mihomoSessionHome(t)}, x.sessionGen.Load())
	if !errors.Is(err, noDevice) {
		t.Fatalf("start = %v, want the device's own error", err)
	}
	if x.tunnel != nil || x.runs("mihomo") || dialer.DefaultInterfaceFinder.Load() != nil {
		t.Error("the failed start left a tunnel or a session")
	}
	requireAdapterFree(t)
}
