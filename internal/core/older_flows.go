package core

import (
	"net/netip"
	"slices"
	"strconv"
)

// olderFlows is what of the open UDP sockets and TCP connections is ended by
// filters. Windows' table gives a socket no remote address, and one bound by its
// connect the unspecified local address, so such a socket is named at each of
// the uplinks: the machine's addresses on the adapters that lead out past the
// tunnel. One bound to IPv6's can carry IPv4 as well.
func olderFlows(sockets, connections []openConnection, uplinks []netip.Addr, ends func(process uint32, local, remote netip.AddrPort) bool) []openConnection {
	var older []openConnection
	for _, socket := range sockets {
		bound := socket.Local.Addr()
		for _, uplink := range uplinks {
			local := netip.AddrPortFrom(uplink, socket.Local.Port())
			at := bound == uplink || bound.IsUnspecified() && (bound.Is6() || uplink.Is4())
			if at && ends(socket.Process, local, netip.AddrPort{}) {
				older = append(older, openConnection{Local: local})
			}
		}
	}
	for _, connection := range connections {
		remote := connection.Remote
		if remote.Addr().Is6() && !remote.Addr().IsLinkLocalUnicast() && ends(connection.Process, connection.Local, remote) {
			older = append(older, openConnection{Local: connection.Local, Remote: remote})
		}
	}
	slices.SortFunc(older, compareOpenConnections)
	return slices.Compact(older) // sockets can share an address and a port
}

// olderFlowFilters blocks each flow by its own addresses and ports. Above the
// blocks stand the permits: the local network, this computer itself and DHCP,
// which a UDP socket can be speaking to, and the service, since a port that a
// program has let go can be given to a socket of the engine.
func olderFlowFilters(flows []openConnection, serviceSID string) []outsideTunnelFilter {
	if len(flows) == 0 {
		return nil
	}
	filters := append(lanFilters(), dhcpFilters()...)
	filters = append(filters, onAllLayers("permit loopback", outsideTunnelWeightLoopback, true, false, []outsideTunnelCondition{{Field: "loopback", Text: "1"}})...)
	if serviceSID != "" {
		filters = append(filters, onAllLayers("permit service", outsideTunnelWeightService, true, false, []outsideTunnelCondition{{Field: "user", Text: serviceSID}})...)
	}
	for _, flow := range flows {
		name, conditions := "block older connection", connectionConditions(flow)
		if !flow.Remote.IsValid() {
			name, conditions = "block older datagrams", []outsideTunnelCondition{
				{Field: "protocol", Text: "udp"},
				{Field: "localAddr", Text: hostPrefix(flow.Local.Addr())},
				{Field: "localPort", Text: strconv.Itoa(int(flow.Local.Port()))},
			}
		}
		layers := []string{outsideTunnelConnect4, outsideTunnelAccept4}
		if flow.Local.Addr().Is6() {
			layers = []string{outsideTunnelConnect6, outsideTunnelAccept6}
		}
		for _, layer := range layers {
			filters = append(filters, outsideTunnelFilter{Name: name, Layer: layer, Weight: outsideTunnelWeightBlock, Conditions: conditions})
		}
	}
	return filters
}
