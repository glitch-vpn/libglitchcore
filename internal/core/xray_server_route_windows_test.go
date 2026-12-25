//go:build !no_xray

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

func setTunnelStands(t *testing.T, stands bool) {
	t.Helper()
	asked := tunnelStands
	tunnelStands = func() bool { return stands }
	t.Cleanup(func() { tunnelStands = asked })
}

// setTrafficBlockOn turns the kill switch on for the test, with no filter laid.
func setTrafficBlockOn(t *testing.T) {
	t.Helper()
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	known, on := trafficBlock.known, trafficBlock.on
	trafficBlock.known, trafficBlock.on = true, true
	t.Cleanup(func() {
		trafficBlockMu.Lock()
		defer trafficBlockMu.Unlock()
		trafficBlock.known, trafficBlock.on = known, on
	})
}

// refuseServerNames makes every lookup of a build fail with reason and returns
// the names it was asked for.
func refuseServerNames(t *testing.T, reason error) (asked func() []string) {
	t.Helper()
	var names []string
	resolver := lookupIPv4
	lookupIPv4 = func(_ context.Context, host string) ([]net.IP, error) {
		names = append(names, host)
		return nil, reason
	}
	t.Cleanup(func() { lookupIPv4 = resolver })
	return func() []string { return names }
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
// fake address under fake-ip, and the kill switch stops the system's lookup.
func TestXrayServerRoute_AsksThePhysicalResolversWhileTheSystemsOwnAreCutOff(t *testing.T) {
	for _, test := range []struct {
		what   string
		cutOff func(*testing.T)
	}{
		{"a tunnel stands", func(t *testing.T) { setTunnelStands(t, true) }},
		{"the kill switch is on", setTrafficBlockOn},
	} {
		t.Run(test.what, func(t *testing.T) { requirePhysicalResolversOnce(t, test.cutOff) })
	}
}

func requirePhysicalResolversOnce(t *testing.T, cutOffSystemResolvers func(*testing.T)) {
	t.Helper()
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
		t.Fatalf("with neither: dialed %s, %v, asked %v, want the name left to the system", dialed, err, asked)
	}
	cutOffSystemResolvers(t)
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

func TestServerNames_ANameNotFoundIsAskedForAgainAfterSomeSeconds(t *testing.T) {
	for _, test := range []struct {
		what  string
		err   error // of the question for IPv4
		asked int   // over three dials, the third after the rest
	}{
		{"denied", errNotInAnswer, 4},
		{"nobody answered", errResolverSilent, 3},
		{"no network", errNoPhysicalDefault, 6},
		{"no DNS server on it yet", errors.New("the physical interface has no DNS servers"), 6},
	} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				asked := 0
				names := serverNameCache{entries: map[string]serverNameEntry{}, lookup: func(_ context.Context, _ string, record uint16) ([]net.IP, error) {
					asked++
					if record == dns.TypeAAAA {
						return nil, errNotInAnswer
					}
					return nil, test.err
				}}
				for _, wait := range []time.Duration{0, serverNameRest - time.Millisecond, time.Millisecond} {
					time.Sleep(wait)
					if _, err := names.address(t.Context(), "dead.test"); !errors.Is(err, test.err) {
						t.Fatalf("dead.test: %v, want %v", err, test.err)
					}
				}
				if asked != test.asked {
					t.Errorf("asked %d times, want %d", asked, test.asked)
				}
			})
		})
	}
}

func TestXrayServerRoute_LeavesEveryAddressItFound(t *testing.T) {
	setTunnelStands(t, true)
	answerServerNames(t, func(context.Context, string, uint16) ([]net.IP, error) {
		return []net.IP{net.IPv4(203, 0, 113, 7), net.IPv4(192, 168, 1, 7)}, nil
	})
	for range 2 {
		var found []net.IP
		_, _, _ = xrayServerRoute(xraydialer.CollectAddresses(t.Context(), &found), xrayNet.TCPDestination(xrayNet.DomainAddress("nas.lan"), 443))
		if len(found) != 2 || found[1].String() != "192.168.1.7" {
			t.Errorf("found %v", found)
		}
	}
}

func TestServerNames_ALateDenialLeavesAnAddressFoundMeanwhile(t *testing.T) {
	names := serverNameCache{entries: map[string]serverNameEntry{}}
	first := true
	names.lookup = func(ctx context.Context, host string, record uint16) ([]net.IP, error) {
		if record == dns.TypeA && !first {
			return []net.IP{net.IPv4(203, 0, 113, 7)}, nil
		}
		if first {
			first = false
			_, _ = names.address(ctx, host)
		}
		return nil, errNotInAnswer
	}
	for range 2 {
		if ip, err := names.address(t.Context(), "server.test"); err != nil || ip.String() != "203.0.113.7" {
			t.Errorf("server.test = %v, %v", ip, err)
		}
	}
}

// The dial that gave up says nothing about the name.
func TestServerNames_ADialGivenUpLeavesTheNameToTheNext(t *testing.T) {
	names := serverNameCache{entries: map[string]serverNameEntry{}, lookup: func(ctx context.Context, _ string, _ uint16) ([]net.IP, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return []net.IP{net.IPv4(203, 0, 113, 7)}, nil
	}}
	gone, leave := context.WithCancel(t.Context())
	leave()
	if _, err := names.address(gone, "server.test"); err == nil {
		t.Fatal("found by a dial that had ended")
	}
	if _, err := names.address(t.Context(), "server.test"); err != nil {
		t.Errorf("the next dial: %v", err)
	}
}

// A start whose server's name the physical interface's resolvers do not tell
// comes up all the same, with the name kept for the dial: the network may come
// after it.
func TestXrayStart_KeepsAServerNameThePhysicalResolversDoNotTell(t *testing.T) {
	for _, test := range []struct {
		what   string
		cutOff func(*testing.T)
		reason error
	}{
		{"beside a tunnel", func(t *testing.T) { setTunnelStands(t, true) }, errors.New("no such name")},
		{"with the kill switch on and no network", func(t *testing.T) {
			setTunnelStands(t, false)
			setTrafficBlockOn(t)
		}, errNoPhysicalDefault},
	} {
		t.Run(test.what, func(t *testing.T) {
			test.cutOff(t)
			asked := refuseServerNames(t, test.reason)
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
			if want := []string{"server.invalid"}; !slices.Equal(asked(), want) {
				t.Fatalf("asked %v, want %v", asked(), want)
			}
		})
	}
}

// silentServerLookup is the failure of a lookup whose DNS server, a socket that
// never answers, let it run out of time.
func silentServerLookup(t *testing.T) error {
	t.Helper()
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err = queryPhysical(ctx, "one.invalid", dns.TypeA, 1, []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		func(ctx context.Context, network, _ string, query *dns.Msg) (*dns.Msg, error) {
			client := dns.Client{Net: network}
			answer, _, err := client.ExchangeContext(ctx, query, server.LocalAddr().String())
			return answer, err
		})
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:") {
		t.Fatalf("lookup = %v, want a timeout that names both ends", err)
	}
	return err
}

// A pool built with no network keeps the servers it knows only by name, and the
// log says once why they have no address, with no name and no address in it.
func TestXrayPool_KeepsEveryServerWithTheKillSwitchOnAndNoNetwork(t *testing.T) {
	setTunnelStands(t, false)
	setTrafficBlockOn(t)
	for _, test := range []struct {
		failure error
		reason  string
	}{
		{errNoPhysicalDefault, "no physical default interface"},
		{&net.DNSError{Err: "no such host", Name: "one.invalid"}, "no such host"},
		{silentServerLookup(t), "no DNS server answered: i/o timeout"},
	} {
		refuseServerNames(t, test.failure)
		logs := captureLogLines(t)
		links := []string{
			"ss://chacha20-ietf-poly1305:pw@one.invalid:8388",
			"trojan://pw@two.invalid:443",
			"ss://chacha20-ietf-poly1305:pw@192.0.2.10:8388",
		}
		res, err := (&engineSession{links: links}).buildXray()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(res.PoolLinks, links) {
			t.Fatalf("pool = %v, want %v", res.PoolLinks, links)
		}
		if said := logs.String(); strings.Count(said, test.reason) != 1 || strings.Contains(said, ".invalid") || strings.Contains(said, "127.0.0.1") {
			t.Fatalf("log = %q, want %q once, no name and no address", said, test.reason)
		}
		if logs.has("left out") {
			t.Fatalf("log = %q, want no server left out", logs)
		}
	}
}

func TestXrayPool_SaysThatAServerIsLeftOut(t *testing.T) {
	setTunnelStands(t, false)
	setTrafficBlockOn(t)
	refuseServerNames(t, errNoPhysicalDefault)
	logs := captureLogLines(t)
	kept := "ss://chacha20-ietf-poly1305:pw@192.0.2.10:8388"
	links := []string{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@one.example.org:443", kept}
	res, err := (&engineSession{links: links}).buildXray()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.PoolLinks, []string{kept}) || !logs.has("left out of the pool") || logs.has("one.example.org") {
		t.Fatalf("pool = %v, log = %q", res.PoolLinks, logs)
	}
}

func BenchmarkInterfaceOutside(b *testing.B) {
	for b.Loop() {
		if _, err := interfaceOutside(netip.MustParseAddr("203.0.113.7")); err != nil {
			b.Skip(err)
		}
	}
}
