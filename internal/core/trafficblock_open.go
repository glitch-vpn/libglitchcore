package core

import (
	"net/netip"
	"slices"
	"strconv"
)

// openConnection is a TCP connection the system has open, and the process it
// belongs to.
type openConnection struct {
	Local   netip.AddrPort
	Remote  netip.AddrPort
	Process uint32
}

// connectionsOutsideTunnel is the open connections that the block's filters do
// not permit. interfaces is the interfaces that have each of this machine's
// addresses. What it leaves out follows the permits of outsideTunnelFilters.
func connectionsOutsideTunnel(open []openConnection, spec outsideTunnelSpec, service uint32, interfaces map[netip.Addr][]uint64) []openConnection {
	var outside []openConnection
	for _, connection := range open {
		remote := connection.Remote.Addr()
		at := interfaces[connection.Local.Addr()]
		_, toItself := interfaces[remote]
		switch {
		case connection.Process == service,
			remote.IsLoopback() || toItself,
			spec.TunLUID != 0 && slices.Contains(at, spec.TunLUID),
			spec.HotspotLUID != 0 && slices.Contains(at, spec.HotspotLUID) && connection.Local.Port() == 53,
			spec.LocalNetworks && connection.Remote.Port() != 53 && permittedLocalNetwork(remote):
			continue
		}
		outside = append(outside, connection)
	}
	return outside
}

func permittedLocalNetwork(addr netip.Addr) bool {
	if fakeIPv6Pools.Contains(addr) {
		return false
	}
	return slices.ContainsFunc(slices.Concat(outsideTunnelLAN4, outsideTunnelLAN6), func(prefix string) bool {
		return netip.MustParsePrefix(prefix).Contains(addr)
	})
}

// openConnectionFilters blocks what each connection sends, at the layer every
// segment passes.
func openConnectionFilters(connections []openConnection) []outsideTunnelFilter {
	var filters []outsideTunnelFilter
	for _, connection := range connections {
		local, remote := connection.Local, connection.Remote
		layer := outsideTunnelSegment4
		if remote.Addr().Is6() {
			layer = outsideTunnelSegment6
		}
		filters = append(filters, outsideTunnelFilter{
			Name: "block open connection", Layer: layer, Weight: outsideTunnelWeightBlock,
			Conditions: []outsideTunnelCondition{
				{Field: "protocol", Text: "tcp"},
				{Field: "localAddr", Text: hostPrefix(local.Addr())},
				{Field: "localPort", Text: strconv.Itoa(int(local.Port()))},
				{Field: "remoteAddr", Text: hostPrefix(remote.Addr())},
				{Field: "remotePort", Text: strconv.Itoa(int(remote.Port()))},
			},
		})
	}
	return filters
}

func hostPrefix(addr netip.Addr) string {
	return netip.PrefixFrom(addr, addr.BitLen()).String()
}
