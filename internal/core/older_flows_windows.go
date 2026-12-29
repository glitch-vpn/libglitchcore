//go:build windows

package core

import (
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var procGetExtendedUDPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")

const udpTableOwnerPID = 1

// olderFlowsBlockedFor is longer than the 30 s or so after which QUIC and calls
// give a silent socket up and open another, which enters the tunnel. What holds
// on for longer is mostly another VPN's own tunnel, which has to go directly.
const olderFlowsBlockedFor = 40 * time.Second

// mostOlderFlows keeps a program with thousands of sockets from holding up the
// start. A computer in ordinary use has under a hundred.
const mostOlderFlows = 1000

// endOlderFlows ends what SetTcpEntry cannot: the UDP sockets of both families
// and the TCP connections over IPv6 that c names, by a block of each. Windows
// ends such a connection at its next packet, so one that is silent both ways stays
// until it speaks, and a program with a UDP socket meets silence until it opens
// another.
//
// The blocks go by themselves after olderFlowsBlockedFor, at lift if that is
// earlier, and with the process. A socket still in use then sends past the
// tunnel again. What a program opens later has the tunnel's address, which none
// of them names. lift is never nil and can be called again. With an error
// nothing is blocked; the caller logs it.
func endOlderFlows(c olderChoice) (lift func(), err error) {
	uplinks, err := uplinkAddresses()
	if err != nil {
		return func() {}, err
	}
	return blockOlderFlows(uplinks, c.ends)
}

func blockOlderFlows(uplinks []netip.Addr, ends func(process uint32, local, remote netip.AddrPort) bool) (lift func(), err error) {
	nothing := func() {}
	sockets, err := readUDPSockets()
	if err != nil {
		return nothing, err
	}
	connections, err := readOpenConnections()
	if err != nil {
		return nothing, err
	}
	// Without the service's own SID its permit alone is missing.
	sid, _ := currentServiceSID()
	older := olderFlows(sockets, connections, uplinks, ends)
	if left := len(older) - mostOlderFlows; left > 0 {
		log.Printf("[older] %d UDP sockets and IPv6 connections opened before the VPN go on past it: too many to block", left)
		older = older[:mostOlderFlows]
	}
	filters := olderFlowFilters(older, sid)
	if len(filters) == 0 {
		return nothing, nil
	}
	remove, err := layDynamicFilters(filters)
	if err != nil {
		return nothing, fmt.Errorf("block the older flows: %w", err)
	}
	remove = sync.OnceFunc(remove)
	timer := time.AfterFunc(olderFlowsBlockedFor, remove)
	return func() {
		timer.Stop()
		remove()
	}, nil
}

// uplinkAddresses is the machine's addresses on the adapters with a default
// route of their own. A virtual switch that carries the network card's address
// is one; a VPN's adapter, this tunnel's included, is not, nor is one that only
// joins virtual machines to the computer.
func uplinkAddresses() ([]netip.Addr, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("read the routes: %w", err)
	}
	leadsOut := map[uint64]bool{}
	for i := range routes {
		if routes[i].DestinationPrefix.PrefixLength != 0 {
			continue
		}
		adapter, err := routes[i].InterfaceLUID.Interface()
		if err == nil && adapter.Type != winipcfg.IfTypePropVirtual && adapter.Type != winipcfg.IfTypeSoftwareLoopback {
			leadsOut[uint64(routes[i].InterfaceLUID)] = true
		}
	}
	interfaces, err := addressInterfaces()
	if err != nil {
		return nil, err
	}
	var uplinks []netip.Addr
	for address, at := range interfaces {
		if !address.IsLinkLocalUnicast() && slices.ContainsFunc(at, func(luid uint64) bool { return leadsOut[luid] }) {
			uplinks = append(uplinks, address)
		}
	}
	return uplinks, nil
}

// readUDPSockets is replaced by a test.
var readUDPSockets = readUDPTable

func readUDPTable() ([]openConnection, error) {
	var sockets []openConnection
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		table, err := readPortTable(procGetExtendedUDPTable, family, udpTableOwnerPID)
		if err != nil {
			return nil, err
		}
		sockets = append(sockets, parseUDPTable(table, family == windows.AF_INET6)...)
	}
	return sockets, nil
}

// parseUDPTable reads MIB_UDPTABLE_OWNER_PID or MIB_UDP6TABLE_OWNER_PID, which
// name no remote address. A port is the first two bytes of its field, in
// network order.
func parseUDPTable(table []byte, v6 bool) []openConnection {
	// The offsets of the port and the process, after the address.
	size, port, process, addr := 12, 4, 8, 4
	if v6 {
		size, port, process, addr = 28, 20, 24, 16
	}
	var sockets []openConnection
	rows := table[4:]
	for range binary.LittleEndian.Uint32(table) {
		if len(rows) < size {
			break
		}
		row := rows[:size]
		rows = rows[size:]
		at, _ := netip.AddrFromSlice(row[:addr])
		sockets = append(sockets, openConnection{
			Local:   netip.AddrPortFrom(at.Unmap(), binary.BigEndian.Uint16(row[port:])),
			Process: binary.LittleEndian.Uint32(row[process:]),
		})
	}
	return sockets
}
