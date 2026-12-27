package core

import (
	"net/netip"
	"slices"
	"testing"
)

func TestConnectionsOutsideTunnelFollowThePermits(t *testing.T) {
	const service, browser, tunnel, uplink, hotspot, down = 7, 8, 21, 22, 23, 24
	interfaces := map[netip.Addr][]uint64{
		netip.MustParseAddr("192.168.1.5"):     {uplink},
		netip.MustParseAddr("2001:db8:1::5"):   {uplink},
		netip.MustParseAddr("198.18.0.1"):      {tunnel, down},
		netip.MustParseAddr("fdfe:dcba::1"):    {tunnel},
		netip.MustParseAddr("192.168.137.1"):   {hotspot},
		netip.MustParseAddr("127.0.0.1"):       {1},
		netip.MustParseAddr("fe80::5"):         {uplink},
		netip.MustParseAddr("169.254.200.200"): {uplink},
	}
	for _, row := range []struct {
		name          string
		local, remote string
		process       uint32
		localNetworks bool
		held          bool
	}{
		{"a page", "192.168.1.5:50000", "203.0.113.1:443", browser, true, true},
		{"a page over IPv6", "[2001:db8:1::5]:50000", "[2001:db8:2::1]:443", browser, true, true},
		{"the service's own, to the server", "192.168.1.5:50001", "203.0.113.1:443", service, true, false},
		{"a page through the tunnel", "198.18.0.1:50000", "203.0.113.1:443", browser, false, false},
		{"a page through the tunnel over IPv6", "[fdfe:dcba::1]:50000", "[fc00::9]:443", browser, false, false},
		{"loopback", "127.0.0.1:50000", "127.0.0.1:1080", browser, false, false},
		{"this machine by its own address", "192.168.1.5:50002", "192.168.1.5:8080", browser, false, false},
		{"a local printer", "192.168.1.5:50000", "192.168.1.9:631", browser, true, false},
		{"a local printer over IPv6", "[fe80::5]:50000", "[fe80::9]:631", browser, true, false},
		{"a local printer with local networks held", "192.168.1.5:50000", "192.168.1.9:631", browser, false, true},
		{"a local resolver", "192.168.1.5:50000", "192.168.1.1:53", browser, true, true},
		{"a fake address past the tunnel", "[2001:db8:1::5]:50000", "[fc00::9]:443", browser, true, true},
		{"a hotspot guest's DNS", "192.168.137.1:53", "192.168.137.20:50000", browser, false, false},
	} {
		connection := openConnection{Local: netip.MustParseAddrPort(row.local), Remote: netip.MustParseAddrPort(row.remote), Process: row.process}
		spec := outsideTunnelSpec{TunLUID: tunnel, HotspotLUID: hotspot, LocalNetworks: row.localNetworks}
		got := connectionsOutsideTunnel([]openConnection{connection}, spec, service, interfaces)
		if (len(got) == 1) != row.held {
			t.Errorf("%s: held %t, want %t", row.name, len(got) == 1, row.held)
		}
	}
}

func TestOpenConnectionFiltersNameOneConnectionEach(t *testing.T) {
	filters := openConnectionFilters([]openConnection{
		{Local: netip.MustParseAddrPort("192.168.1.5:50000"), Remote: netip.MustParseAddrPort("203.0.113.1:443")},
		{Local: netip.MustParseAddrPort("[2001:db8:1::5]:50001"), Remote: netip.MustParseAddrPort("[2001:db8:2::1]:8443")},
	})
	want := [][]string{
		{outsideTunnelSegment4, "tcp", "192.168.1.5/32", "50000", "203.0.113.1/32", "443"},
		{outsideTunnelSegment6, "tcp", "2001:db8:1::5/128", "50001", "2001:db8:2::1/128", "8443"},
	}
	if len(filters) != len(want) {
		t.Fatalf("%d filters, want %d", len(filters), len(want))
	}
	for i, filter := range filters {
		got := []string{filter.Layer}
		for _, condition := range filter.Conditions {
			got = append(got, condition.Text)
		}
		if filter.Permit || !slices.Equal(got, want[i]) {
			t.Errorf("filter %d = %v, permits %t; want %v", i, got, filter.Permit, want[i])
		}
	}
}
