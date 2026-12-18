//go:build !windows

package core

import (
	"net"
	"net/netip"
)

var publicIPv6 = netip.MustParsePrefix("2000::/3")

// The tunnel's own address is unique-local and cannot supply public IPv6.
func systemCarriesIPv6(netip.Addr, string) bool {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && publicIPv6.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}
