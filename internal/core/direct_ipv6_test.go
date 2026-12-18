package core

import (
	"net/netip"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestAdmitTCPFlow_ResetsDirectIPv6WhenTheNetworkHasNone(t *testing.T) {
	prev := localCarriesIPv6
	t.Cleanup(func() { localCarriesIPv6 = prev })
	localCarriesIPv6 = func(netip.Addr, string) bool { return false }

	directAll := newTestSession()
	directAll.ipResolve.Store(ipResolveConfig{
		hasRouting:      true,
		routing:         routing.Profile{Mode: routing.ModeDirectAll},
		directInterface: "test-interface",
	})
	site := netip.MustParseAddrPort("[2001:db8::1]:443")
	localCarriesIPv6 = func(destination netip.Addr, iface string) bool {
		if destination != site.Addr() || iface != "test-interface" {
			t.Fatalf("checked IPv6 for %s on %q, want %s on the bound interface", destination, iface, site.Addr())
		}
		return false
	}
	if got := directAll.admitTCPFlow(site); got != tcpReset {
		t.Fatalf("direct-all with no local IPv6: %v, want reset", got)
	}
	if got := directAll.admitTCPFlow(netip.MustParseAddrPort("[fd00:1::2]:443")); got != tcpAdmit {
		t.Fatalf("a direct unique-local address without a public route: %v, want admit", got)
	}
	localCarriesIPv6 = func(netip.Addr, string) bool { return true }
	directAll.exitIPv6.Store(exitIPv6Absent)
	if got := directAll.admitTCPFlow(site); got != tcpAdmit {
		t.Fatalf("direct-all on a network with IPv6: %v, want admit", got)
	}

	localCarriesIPv6 = func(netip.Addr, string) bool { return false }
	proxyAll := newTestSession()
	proxyAll.ipResolve.Store(ipResolveConfig{
		hasRouting: true,
		routing:    routing.Profile{Mode: routing.ModeProxyAll},
	})
	if got := proxyAll.admitTCPFlow(site); got != tcpAdmit {
		t.Fatalf("a proxied IPv6 flow: %v, want admit", got)
	}

	byCIDR := newTestSession()
	byCIDR.ipResolve.Store(ipResolveConfig{
		hasRouting: true,
		routing: routing.Profile{Mode: routing.ModeProxyAll, Tiers: []routing.Tier{{
			Direct: []string{"2001:db8:1::/48"},
			Proxy:  []string{"2001:db8:2::/48"},
		}}},
	})
	if got := byCIDR.admitTCPFlow(netip.MustParseAddrPort("[2001:db8:1::1]:443")); got != tcpReset {
		t.Fatalf("a direct CIDR: %v, want reset", got)
	}
	if got := byCIDR.admitTCPFlow(netip.MustParseAddrPort("[2001:db8:2::1]:443")); got != tcpAdmit {
		t.Fatalf("a proxy CIDR: %v, want admit", got)
	}

	// A config that never named a profile keeps the exit's judgement.
	unset := newTestSession()
	unset.ipResolve.Store(ipResolveConfig{routing: routing.Profile{Mode: routing.ModeDirectAll}})
	if got := unset.admitTCPFlow(site); got != tcpAdmit {
		t.Fatalf("no profile stored: %v, want admit", got)
	}
}
