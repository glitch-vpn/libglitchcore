//go:build windows

package procname

import "golang.org/x/sys/windows"

// HoldsIPv4Wildcard reports whether a socket listens on (TCP) or is bound to
// (UDP) the IPv4 wildcard at port, a dual-stack IPv6 wildcard included.
func HoldsIPv4Wildcard(tcp bool, port uint16) (bool, error) {
	proc, class := getExtendedUDP, uintptr(udpTableOwnerPid)
	if tcp {
		proc, class = getExtendedTCP, uintptr(tcpTableOwnerPidAll)
	}
	table, err := fetchTable(proc, windows.AF_INET, class)
	if err != nil {
		return false, err
	}
	return holdsIPv4Wildcard(table, layoutFor(tcp, false), port), nil
}
