//go:build !no_xray

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func setTunnelStands(t *testing.T, stands bool) {
	t.Helper()
	asked := tunnelStands
	tunnelStands = func() bool { return stands }
	t.Cleanup(func() { tunnelStands = asked })
}

// answerServerNames takes the place of the physical interface's resolvers.
func answerServerNames(t *testing.T, lookup func(ctx context.Context, host string, record uint16) ([]net.IP, error)) {
	t.Helper()
	physical := serverNames.lookup
	forget := func() {
		serverNames.mu.Lock()
		defer serverNames.mu.Unlock()
		serverNames.entries = map[string]serverNameEntry{}
	}
	forget()
	serverNames.lookup = lookup
	t.Cleanup(func() {
		serverNames.lookup = physical
		forget()
	})
}

func TestXrayServerRoute_LeavesByTheDefaultInterface(t *testing.T) {
	physical, err := physicalDefault()
	if err != nil {
		t.Skipf("no default route on this machine: %v", err)
	}
	if _, err := net.InterfaceByName(physical.name); err != nil {
		t.Errorf("xray cannot bind to %q: %v", physical.name, err)
	}
	for _, server := range []struct{ address, interfaceName string }{
		{"203.0.113.7", physical.name},
		{"2001:db8::7", physical.name},
		{"127.0.0.5", ""}, // no adapter reaches it
		{"::1", ""},
		{"localhost", ""},
	} {
		dst := xrayNet.TCPDestination(xrayNet.ParseAddress(server.address), 443)
		dialed, name, err := xrayServerRoute(t.Context(), dst)
		if err != nil || name != server.interfaceName || dialed != dst {
			t.Errorf("%s: dialed %s by %q, %v, want itself by %q", server.address, dialed, name, err, server.interfaceName)
		}
		// A direct flow takes the same way out, save that it never reaches
		// the machine's own loopback.
		if dialed, name, err := xrayDirectRoute(t.Context(), dst); err != nil || name != physical.name || dialed != dst {
			t.Errorf("direct to %s: dialed %s by %q, %v, want itself by %q", server.address, dialed, name, err, physical.name)
		}
	}
}

// An address on a network of the machine's own leaves by that network's
// adapter, a virtual machine's or a second card's, and not by the default one.
func TestInterfaceOutside_IsTheOneOnTheAddressesNetwork(t *testing.T) {
	adapters, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, adapter := range adapters {
		if adapter.Flags&net.FlagUp == 0 || adapter.Flags&net.FlagLoopback != 0 || adapter.Name == desktopAdapterName {
			continue
		}
		addresses, _ := adapter.Addrs()
		for _, address := range addresses {
			prefix, ok := address.(*net.IPNet)
			if !ok || prefix.IP.To4() == nil {
				continue
			}
			own, _ := netip.AddrFromSlice(prefix.IP)
			if name, err := interfaceOutside(own); err != nil || name != adapter.Name {
				t.Errorf("%s leaves by %q, %v, want %q", own, name, err, adapter.Name)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Skip("no adapter with an IPv4 address is up")
	}
}

// While a tunnel stands its own resolver would answer for a server, with a
// fake address under fake-ip.
func TestXrayServerRoute_AsksThePhysicalResolversWhileATunnelStands(t *testing.T) {
	if _, err := physicalDefault(); err != nil {
		t.Skipf("no default route on this machine: %v", err)
	}
	var asked []string
	answerServerNames(t, func(_ context.Context, host string, record uint16) ([]net.IP, error) {
		asked = append(asked, dns.TypeToString[record]+" "+host)
		if record == dns.TypeA {
			return []net.IP{net.IPv4(203, 0, 113, 7)}, nil
		}
		return nil, errors.New("no such record")
	})
	setTunnelStands(t, false)
	dst := xrayNet.UDPDestination(xrayNet.DomainAddress("server.test"), 443)
	if dialed, _, err := xrayServerRoute(t.Context(), dst); err != nil || dialed != dst || len(asked) != 0 {
		t.Fatalf("with no tunnel: dialed %s, %v, asked %v, want the name left to the system", dialed, err, asked)
	}
	setTunnelStands(t, true)
	for range 2 {
		dialed, _, err := xrayServerRoute(t.Context(), dst)
		if want := xrayNet.UDPDestination(xrayNet.ParseAddress("203.0.113.7"), 443); err != nil || dialed != want {
			t.Fatalf("dialed %s, %v, want %s", dialed, err, want)
		}
	}
	if want := []string{"A server.test"}; !slices.Equal(asked, want) {
		t.Fatalf("asked %v, want %v", asked, want)
	}
}

func TestServerNames_AnAddressServesForAMinuteAndIPv6StandsInForIPv4(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var asked []string
		names := serverNameCache{entries: map[string]serverNameEntry{}, lookup: func(_ context.Context, host string, record uint16) ([]net.IP, error) {
			asked = append(asked, dns.TypeToString[record]+" "+host)
			switch {
			case host == "silent.test":
				return nil, errResolverSilent
			case host == "six.test" && record == dns.TypeAAAA:
				return []net.IP{net.ParseIP("2001:db8::7")}, nil
			}
			return nil, errors.New("no such record")
		}}
		for range 2 {
			if ip, err := names.address(t.Context(), "six.test"); err != nil || ip.String() != "2001:db8::7" {
				t.Fatalf("six.test = %v, %v", ip, err)
			}
		}
		time.Sleep(serverNameLife)
		_, _ = names.address(t.Context(), "six.test")
		if _, err := names.address(t.Context(), "silent.test"); !errors.Is(err, errResolverSilent) {
			t.Fatalf("silent.test: %v", err)
		}
		want := []string{"A six.test", "AAAA six.test", "A six.test", "AAAA six.test", "A silent.test"}
		if !slices.Equal(asked, want) {
			t.Fatalf("asked %v, want %v", asked, want)
		}
	})
}

// A start beside a standing tunnel asks the physical interface's resolvers for
// its server's name, and one they do not know is kept for the dial.
func TestXrayStart_BesideATunnelAsksThePhysicalResolvers(t *testing.T) {
	setTunnelStands(t, true)
	var asked []string
	resolver := lookupIPv4
	lookupIPv4 = func(_ context.Context, host string) ([]net.IP, error) {
		asked = append(asked, host)
		return nil, errors.New("no such name")
	}
	t.Cleanup(func() { lookupIPv4 = resolver })
	request, _ := xrayProxyStart(t)
	request.Config = "ss://chacha20-ietf-poly1305:pw@server.invalid:8388"
	x := newXraySessionController(t)
	options, err := optsFromRequest(request, "xray")
	if err != nil {
		t.Fatal(err)
	}
	options.routing = routing.Profile{}
	if err := startOnly(x, "xray", []string{request.Config}, nil, options, x.sessionGen.Load()); err != nil {
		t.Fatalf("start: %v", err)
	}
	if want := []string{"server.invalid"}; !slices.Equal(asked, want) {
		t.Fatalf("asked %v, want %v", asked, want)
	}
}

func BenchmarkInterfaceOutside(b *testing.B) {
	for b.Loop() {
		if _, err := interfaceOutside(netip.MustParseAddr("203.0.113.7")); err != nil {
			b.Skip(err)
		}
	}
}
