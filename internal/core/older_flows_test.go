package core

import (
	"net/netip"
	"slices"
	"testing"
)

func TestOlderFlowsNamesEachFlowPastTheTunnel(t *testing.T) {
	const browser, service = 100, 200
	uplinks := []netip.Addr{netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("2001:db8:1::5")}
	ends := func(process uint32, _, _ netip.AddrPort) bool { return process != service }
	for _, row := range []struct {
		name          string
		local, remote string
		process       uint32
		want          []string
	}{
		{"connected over IPv4", "0.0.0.0:50000", "", browser, []string{"192.168.1.5:50000"}},
		{"connected over IPv6, or over both", "[::]:50000", "", browser, []string{"192.168.1.5:50000", "[2001:db8:1::5]:50000"}},
		{"bound to an uplink's address", "192.168.1.5:50000", "", browser, []string{"192.168.1.5:50000"}},
		{"bound to an uplink's IPv6 address", "[2001:db8:1::5]:50000", "", browser, []string{"[2001:db8:1::5]:50000"}},
		{"bound to the tunnel", "198.18.0.1:50000", "", browser, nil},
		{"bound to a virtual machines' network", "172.20.0.1:50000", "", browser, nil},
		{"bound to loopback", "127.0.0.1:50000", "", browser, nil},
		{"the service's own", "0.0.0.0:50000", "", service, nil},
		{"a page over IPv6", "[2001:db8:1::5]:50000", "[2001:db8:2::1]:443", browser, []string{"[2001:db8:1::5]:50000 [2001:db8:2::1]:443"}},
		{"a page over IPv4, which SetTcpEntry ends", "192.168.1.5:50000", "203.0.113.1:443", browser, nil},
		{"a printer by its link-local address", "[fe80::5]:50000", "[fe80::9]:631", browser, nil},
		{"the service's own over IPv6", "[2001:db8:1::5]:50000", "[2001:db8:2::1]:443", service, nil},
	} {
		open := []openConnection{{Local: netip.MustParseAddrPort(row.local), Process: row.process}}
		var sockets, connections []openConnection
		if row.remote == "" {
			sockets = append(open, open...) // two sockets that share the port
		} else {
			open[0].Remote = netip.MustParseAddrPort(row.remote)
			connections = open
		}
		var got []string
		for _, flow := range olderFlows(sockets, connections, uplinks, ends) {
			name := flow.Local.String()
			if flow.Remote.IsValid() {
				name += " " + flow.Remote.String()
			}
			got = append(got, name)
		}
		if !slices.Equal(got, row.want) {
			t.Errorf("%s: %v, want %v", row.name, got, row.want)
		}
	}
}

func TestOlderFlowFiltersBlockOneFlowEach(t *testing.T) {
	const service = "S-1-5-80-1-2-3-4-5"
	filters := olderFlowFilters([]openConnection{
		{Local: netip.MustParseAddrPort("192.168.1.5:50000")},
		{Local: netip.MustParseAddrPort("[2001:db8:1::5]:50000")},
		{Local: netip.MustParseAddrPort("[2001:db8:1::5]:50001"), Remote: netip.MustParseAddrPort("[2001:db8:2::1]:443")},
	}, service)
	var blocks [][]string
	permits := map[string]int{}
	for _, filter := range filters {
		if filter.Permit {
			if filter.Weight <= outsideTunnelWeightBlock || filter.Hard {
				t.Errorf("%s has weight %d, hard %t: it must stand above the blocks and end nothing beyond them", filter.Name, filter.Weight, filter.Hard)
			}
			permits[filter.Name]++
			continue
		}
		block := []string{filter.Layer}
		for _, condition := range filter.Conditions {
			block = append(block, condition.Field, condition.Text)
		}
		blocks = append(blocks, block)
	}
	four := []string{"protocol", "udp", "localAddr", "192.168.1.5/32", "localPort", "50000"}
	six := []string{"protocol", "udp", "localAddr", "2001:db8:1::5/128", "localPort", "50000"}
	connection := []string{"protocol", "tcp", "localAddr", "2001:db8:1::5/128", "localPort", "50001", "remoteAddr", "2001:db8:2::1/128", "remotePort", "443"}
	want := [][]string{
		append([]string{outsideTunnelConnect4}, four...), append([]string{outsideTunnelAccept4}, four...),
		append([]string{outsideTunnelConnect6}, six...), append([]string{outsideTunnelAccept6}, six...),
		append([]string{outsideTunnelConnect6}, connection...), append([]string{outsideTunnelAccept6}, connection...),
	}
	if !slices.EqualFunc(blocks, want, slices.Equal) {
		t.Errorf("blocks %v, want %v", blocks, want)
	}
	if permits["permit lan"] != len(lanFilters()) || permits["permit loopback"] != 4 || permits["permit service"] != 4 {
		t.Errorf("permits %v: the local network, this computer or the service is left out", permits)
	}
	if left := olderFlowFilters(nil, service); left != nil {
		t.Errorf("nothing to end, and %d filters", len(left))
	}
}
