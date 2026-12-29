//go:build with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/control"
	xrayNet "github.com/xtls/xray-core/common/net"
)

func networkOn(index, mtu int, addresses ...string) *control.Interface {
	on := &control.Interface{Index: index, MTU: mtu}
	for _, address := range addresses {
		on.Addresses = append(on.Addresses, netip.MustParsePrefix(address))
	}
	return on
}

// The connections to a server are given up when the network they left by is
// gone, once, and for nothing less.
func TestOutsideNetwork_SaysWhenTheMachineMoved(t *testing.T) {
	cable := networkOn(4, 1500, "192.168.1.5/24", "fe80::1/64", "2001:db8:1::5/64", "2001:db8:1::aaaa/128")
	wifi := networkOn(9, 1500, "192.168.1.6/24")
	two := networkOn(4, 1500, "192.168.1.5/24", "192.168.1.7/24", "2001:db8:1::5/64", "2001:db8:2::5/64")
	cases := []struct {
		name     string
		overIPv6 bool
		noSource bool
		reports  []*control.Interface
		want     int
	}{
		{name: "the first report", reports: []*control.Interface{cable}},
		{name: "from the cable to Wi-Fi", reports: []*control.Interface{cable, wifi}, want: 1},
		{name: "with nothing between them", reports: []*control.Interface{cable, nil, wifi}, want: 1},
		{name: "the cable out", reports: []*control.Interface{cable, nil}},
		{name: "the cable out and in", reports: []*control.Interface{cable, nil, cable}, want: 1},
		{name: "a start without a network", reports: []*control.Interface{nil, wifi}, want: 1},
		{name: "another address", reports: []*control.Interface{cable, networkOn(4, 1500, "10.0.0.7/24")}, want: 1},
		{name: "another MTU", reports: []*control.Interface{cable, networkOn(4, 1400, "192.168.1.5/24", "2001:db8:1::5/64")}},
		{name: "a new temporary address", overIPv6: true, reports: []*control.Interface{cable, networkOn(4, 1500, "192.168.1.5/24", "2001:db8:1::5/64", "2001:db8:1::bbbb/128")}},
		{name: "IPv6 that comes later", overIPv6: true, reports: []*control.Interface{wifi, networkOn(9, 1500, "192.168.1.6/24", "2001:db8:2::6/64")}},
		{name: "a second address that comes and goes", reports: []*control.Interface{cable, two, cable}},
		{name: "the address in use gone and the second left", reports: []*control.Interface{two, networkOn(4, 1500, "192.168.1.7/24", "2001:db8:1::5/64")}, want: 1},
		{name: "an address gone with none known to be in use", noSource: true, reports: []*control.Interface{two, cable}, want: 1},
		{name: "another IPv6 network", overIPv6: true, reports: []*control.Interface{cable, networkOn(4, 1500, "192.168.1.5/24", "2001:db8:2::5/64")}, want: 1},
		{name: "a second IPv6 network gone", overIPv6: true, reports: []*control.Interface{two, cable}},
		{name: "IPv6 gone with every server on IPv4", reports: []*control.Interface{cable, networkOn(4, 1500, "192.168.1.5/24")}},
	}
	t.Cleanup(func() { serversOverIPv6.Store(false) })
	for _, c := range cases {
		moves := 0
		serversOverIPv6.Store(c.overIPv6)
		firstOfItsKind := func(on *control.Interface, network, _ string) netip.Addr {
			for _, own := range on.Addresses {
				if !c.noSource && own.Addr().IsGlobalUnicast() && own.Addr().Is6() == (network == "udp6") {
					return own.Addr()
				}
			}
			return netip.Addr{}
		}
		n := &outsideNetwork{moved: func() { moves++ }, sourceOn: firstOfItsKind}
		for _, report := range c.reports {
			n.defaultChanged(report, 0)
		}
		if moves != c.want {
			t.Errorf("%s: moved %d times, want %d", c.name, moves, c.want)
		}
	}
}

// The address asked for is the one this machine's own sockets leave from.
func TestSourceOn_IsAnAddressOfTheDefaultInterface(t *testing.T) {
	n, err := followOutsideNetwork(func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer n.close()
	on := n.monitor.DefaultInterface()
	if on == nil {
		t.Skip("no network")
	}
	source := sourceOn(on, "udp4", "192.0.2.1:9")
	if !slices.ContainsFunc(on.Addresses, func(own netip.Prefix) bool { return own.Addr() == source }) {
		t.Errorf("a socket on %s leaves from %q, none of its addresses", on.Name, source)
	}
}

// Both engines say when a server is dialed at an IPv6 address.
func TestServersOverIPv6(t *testing.T) {
	t.Cleanup(func() { serversOverIPv6.Store(false) })
	out := mihomoWayOut{&outsideNetwork{interfaces: control.NewDefaultInterfaceFinder(), monitor: noDefaultInterface{}}}
	dials := map[string]func(address netip.Addr){"mihomo": func(address netip.Addr) { out.FindInterfaceName(address) }}
	if xrayServerRoute != nil {
		dials["xray"] = func(address netip.Addr) {
			_, _, _ = xrayServerRoute(t.Context(), xrayNet.TCPDestination(xrayNet.IPAddress(address.AsSlice()), 443))
		}
	}
	for engine, dial := range dials {
		serversOverIPv6.Store(false)
		dial(netip.MustParseAddr("192.0.2.1"))
		if serversOverIPv6.Load() {
			t.Errorf("%s: an IPv4 address counts as IPv6", engine)
		}
		dial(netip.MustParseAddr("2001:db8::1"))
		if !serversOverIPv6.Load() {
			t.Errorf("%s: an IPv6 server is not told of", engine)
		}
	}
}

type noDefaultInterface struct{ tun.DefaultInterfaceMonitor }

func (noDefaultInterface) DefaultInterface() *control.Interface { return nil }

// An app's connection through a server ends when the machine moves to another
// network, by either engine, and the next one is carried.
func TestTunnel_DialsItsServersAnewOnAnotherNetwork(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			if engine == "xray" && runtime.GOOS != "windows" {
				t.Skip("the platform routes xray's tunnel here")
			}
			x, _, apps, asked := startTunnelSession(t, engine)
			waitFor(t, "the liveness loop", func() bool {
				s := x.current.Load()
				s.loopsMu.Lock()
				defer s.loopsMu.Unlock()
				return s.livenessReset != nil
			})
			conn, err := dialTunTCP(t, apps, netip.AddrPortFrom(tunTestDest, 443))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			requireAsked(t, asked, "tcp:"+tunTestDest.String())

			x.tunnel.outside.moved()
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, err = conn.Read(make([]byte, 1))
			if timeout, ok := err.(net.Error); err == nil || ok && timeout.Timeout() {
				t.Fatalf("the connection by the old network still stands: %v", err)
			}
			requireTunnelCarries(t, apps, asked, "after-the-move.example")
		})
	}
}

// A move during a start or a change is for the session that comes of it, and one
// reported as the tunnel closes is not for the session after it.
func TestTunnel_AMoveIsOnlyForItsOwnSession(t *testing.T) {
	var closed atomic.Int32
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) {
		return adapterTun{channelTun: channelTun{ep: channel.New(8, 1500, "")}, closed: &closed}, nil
	})
	x := &CoreController{}
	if err := openAdapterTunnel(x); err != nil {
		t.Fatal(err)
	}
	left := x.tunnel
	x.coreMutex.Lock() // as a start and a change hold it to their end
	left.outside.moved()
	time.Sleep(50 * time.Millisecond)
	s := x.standIn("test", 0)
	s.livenessReset = make(chan struct{}, 1)
	x.coreMutex.Unlock()
	select {
	case <-s.livenessReset:
	case <-time.After(10 * time.Second):
		t.Error("the session that came of the start was not told")
	}
	x.closeTunnel()
	x.resetOverMovedNetwork(left)
	if len(s.livenessReset) != 0 {
		t.Error("the closed tunnel's report reached the next session")
	}
}
