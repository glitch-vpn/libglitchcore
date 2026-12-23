//go:build !windows && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"errors"
	"net"
	"net/netip"

	"github.com/metacubex/sing/common/control"
)

var errNoWayOut = errors.New("no interface leads out beside the tunnel")

func (n *outsideNetwork) interfaceTo(destination netip.Addr) (string, error) {
	if name := interfaceOnNetworkOf(destination.Unmap(), n.interfaces.Interfaces()); name != "" {
		return name, nil
	}
	if current := n.monitor.DefaultInterface(); current != nil && current.Name != desktopAdapterName {
		return current.Name, nil
	}
	return "", errNoWayOut
}

// interfaceOnNetworkOf is the interface that is up with an address on
// destination's own network, the narrowest one of several, "" when there is none
// but the tunnel's.
func interfaceOnNetworkOf(destination netip.Addr, interfaces []control.Interface) string {
	name, longest := "", -1
	for _, candidate := range interfaces {
		if candidate.Flags&net.FlagUp == 0 || candidate.Name == desktopAdapterName {
			continue
		}
		for _, prefix := range candidate.Addresses {
			if network := netip.PrefixFrom(prefix.Addr().WithZone(""), prefix.Bits()); network.Bits() > longest && network.Contains(destination) {
				name, longest = candidate.Name, network.Bits()
			}
		}
	}
	return name
}

// tunnelRouteReader: only Windows' routes are watched.
func tunnelRouteReader() (routeReader, error) { return nil, nil }

// tunnelTakesIPv6 is false with IPv6 switched off for the whole machine, where
// an adapter takes no IPv6 address.
func tunnelTakesIPv6() bool {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, address := range addresses {
		if prefix, ok := address.(*net.IPNet); ok && prefix.IP.To4() == nil {
			return true
		}
	}
	return false
}
