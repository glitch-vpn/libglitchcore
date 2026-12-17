package core

import (
	"net/netip"
	"strings"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// interfaceOutside is the interface a socket of the core's own leaves by to
// destination, beside the tunnel: the one whose network holds the address, else
// the machine's default. Both are read as they are now, so a socket opened after
// a move from Wi-Fi to cable leaves by the cable.
func interfaceOutside(destination netip.Addr) (string, error) {
	if name := interfaceHolding(destination.Unmap()); name != "" {
		return name, nil
	}
	physical, err := physicalDefault()
	return physical.name, err
}

// interfaceHolding is the interface with an address on destination's own
// network, "" when there is none but the tunnel's or the loopback.
func interfaceHolding(destination netip.Addr) string {
	family := winipcfg.AddressFamily(windows.AF_INET)
	if destination.Is6() {
		family = windows.AF_INET6
	}
	addresses, err := winipcfg.GetUnicastIPAddressTable(family)
	if err != nil {
		return ""
	}
	name, longest := "", -1
	for _, address := range addresses {
		network := netip.PrefixFrom(address.Address.Addr().WithZone(""), int(address.OnLinkPrefixLength))
		if network.Bits() <= longest || !network.Contains(destination) {
			continue
		}
		row, err := address.InterfaceLUID.Interface()
		if err != nil || row.OperStatus != winipcfg.IfOperStatusUp || row.Type == winipcfg.IfTypeSoftwareLoopback ||
			strings.EqualFold(row.Alias(), desktopAdapterName) {
			continue
		}
		name, longest = row.Alias(), network.Bits()
	}
	return name
}
