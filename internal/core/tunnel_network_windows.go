//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// interfaceTo reads the system's tables as they are, so it is ahead of the
// monitor, which waits out a burst of changes.
func (*outsideNetwork) interfaceTo(destination netip.Addr) (string, error) {
	return interfaceOutside(destination)
}

// machineHasIPv6 is false with IPv6 switched off for the whole machine, where
// an adapter takes no IPv6 address.
func machineHasIPv6() bool {
	rows, err := winipcfg.GetIPInterfaceTable(windows.AF_INET6)
	if err != nil {
		return false
	}
	for i := range rows {
		if row, err := rows[i].InterfaceLUID.Interface(); err == nil && row.Type != winipcfg.IfTypeSoftwareLoopback {
			return true
		}
	}
	return false
}
