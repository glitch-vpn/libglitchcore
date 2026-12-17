//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"net/netip"
	"slices"
	"testing"

	tun "github.com/metacubex/sing-tun"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestTunnelOptions_WindowsLetSingTunOwnTheAdapterRoutesAndDNS(t *testing.T) {
	options := tunnelOptions("windows", tunnelSpecOf(engineOpts{routing: routing.Profile{LocalNetworks: true}}), -1)
	if options.Name != desktopAdapterName || options.Inet4Address[0].Addr() != desktopTunnelAddress {
		t.Errorf("adapter %q at %v, want the kept %q at %s, by which a standing tunnel is known", options.Name, options.Inet4Address, desktopAdapterName, desktopTunnelAddress)
	}
	if !options.AutoRoute || !options.StrictRoute {
		t.Errorf("auto route %v, strict route %v: both are on", options.AutoRoute, options.StrictRoute)
	}
	asked, err := options.Inet4DNSAddress()
	if err != nil || options.DNSMode != tun.DNSModeHijack || len(asked) != 1 || !options.Inet4Address[0].Contains(asked[0]) {
		t.Errorf("DNS mode %q asks %v (%v), want an address on the adapter's own network %v", options.DNSMode, asked, err, options.Inet4Address)
	}
	if len(options.Inet6Address) != 1 {
		t.Errorf("IPv6 on: addresses %v, want the TUN's IPv6 one", options.Inet6Address)
	}
	if !options.StrictRouteLocalNetworksDirect {
		t.Error("local networks direct, and the strict route does not let local IPv6 pass")
	}
	if options.FileDescriptor != 0 {
		t.Errorf("a Windows TUN carries fd %d", options.FileDescriptor)
	}

	ranges, err := options.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatal(err)
	}
	if len(options.Inet4RouteExcludeAddress)+len(options.Inet6RouteExcludeAddress) != 0 ||
		!slices.Equal(ranges, slices.Concat(options.Inet4RouteAddress, options.Inet6RouteAddress)) {
		t.Fatal("explicit Windows routes were changed by sing-tun")
	}
	routed := func(addr string) bool {
		for _, r := range ranges {
			if r.Contains(netip.MustParseAddr(addr)) {
				return true
			}
		}
		return false
	}
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "203.0.113.9": true, "11.0.0.1": true,
		"10.1.2.3": false, "172.16.9.9": false, "192.168.1.20": false, // local networks
	} {
		if routed(addr) != want {
			t.Errorf("%s routed into the TUN = %v, want %v", addr, !want, want)
		}
	}
}

func TestTunnelOptions_WindowsKeepsLocalNetworksOnTheTUNUnlessTheProfileSaysOtherwise(t *testing.T) {
	options := tunnelOptions("windows", tunnelSpecOf(engineOpts{routing: routing.Profile{DisableIPv6: true}}), -1)
	if len(options.Inet4RouteExcludeAddress) != 0 {
		t.Errorf("excluded %v with local networks off", options.Inet4RouteExcludeAddress)
	}
	if len(options.Inet6Address) != 0 {
		t.Errorf("IPv6 off: addresses %v; strict route blocks IPv6 only while the TUN has none", options.Inet6Address)
	}
	if options.StrictRouteLocalNetworksDirect {
		t.Error("local networks proxied, and the strict route lets local IPv6 pass")
	}
}

func TestTunnelOptions_AFdIsTheWholeSetupWhereThePlatformRoutes(t *testing.T) {
	options := tunnelOptions("android", tunnelSpecOf(engineOpts{routing: routing.Profile{LocalNetworks: true}}), 42)
	if options.FileDescriptor != 42 {
		t.Errorf("fd %d, want the platform's 42", options.FileDescriptor)
	}
	if options.AutoRoute || options.StrictRoute || len(options.Inet4RouteExcludeAddress) != 0 || len(options.DNSServers) != 0 {
		t.Errorf("options %+v: sing-tun must not route, exclude or set DNS where VpnService does", options)
	}
}

func TestTunnelOptions_AnotherDesktopLeavesLocalNetworksOffItsRoutes(t *testing.T) {
	for _, localNetworks := range []bool{true, false} {
		options := tunnelOptions("linux", tunnelSpecOf(engineOpts{routing: routing.Profile{LocalNetworks: localNetworks}}), -1)
		if !options.AutoRoute || options.StrictRoute || options.DNSMode != tun.DNSModeHijack {
			t.Errorf("auto route %v, strict route %v, DNS mode %q", options.AutoRoute, options.StrictRoute, options.DNSMode)
		}
		ranges, err := options.BuildAutoRouteRanges(true)
		if err != nil {
			t.Fatal(err)
		}
		for address, want := range map[string]bool{"203.0.113.9": true, "192.168.1.20": !localNetworks} {
			routed := slices.ContainsFunc(ranges, func(r netip.Prefix) bool { return r.Contains(netip.MustParseAddr(address)) })
			if routed != want {
				t.Errorf("local networks direct %v: %s routed into the TUN = %v", localNetworks, address, routed)
			}
		}
	}
}
