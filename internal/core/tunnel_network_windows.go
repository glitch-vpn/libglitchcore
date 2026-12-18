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

// tunnelTakesIPv6 is false where the tunnel's adapter has no IPv6 of its own,
// switched off on it or for the whole machine: an IPv6 address set on it fails
// the start. An adapter that the start is yet to create is judged by the
// others.
func tunnelTakesIPv6() bool {
	if adapter, err := winipcfg.LUIDFromGUID(adapterGUID(desktopAdapterName)); err == nil {
		return adapterHasIPv6(adapter)
	}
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

func adapterHasIPv6(adapter winipcfg.LUID) bool {
	_, err := adapter.IPInterface(windows.AF_INET6)
	return err == nil
}
