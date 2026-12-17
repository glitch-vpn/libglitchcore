//go:build !windows && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"errors"
	"net"
	"net/netip"
)

var errNoWayOut = errors.New("no interface leads out beside the tunnel")

func (n *outsideNetwork) interfaceTo(destination netip.Addr) (string, error) {
	if own, err := n.interfaces.ByAddr(destination.Unmap()); err == nil && own.Name != desktopAdapterName {
		return own.Name, nil
	}
	if current := n.monitor.DefaultInterface(); current != nil && current.Name != desktopAdapterName {
		return current.Name, nil
	}
	return "", errNoWayOut
}

// machineHasIPv6 is false with IPv6 switched off for the whole machine, where
// an adapter takes no IPv6 address.
func machineHasIPv6() bool {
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
