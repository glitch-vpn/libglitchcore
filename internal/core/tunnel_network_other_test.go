//go:build !windows && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"net"
	"net/netip"
	"testing"

	"github.com/metacubex/sing/common/control"
)

// The socket to an address on a network of the machine's own leaves by an
// interface that carries that network now, the narrowest one of several.
func TestInterfaceOnNetworkOf(t *testing.T) {
	on := func(name string, flags net.Flags, networks ...string) control.Interface {
		i := control.Interface{Name: name, Flags: flags}
		for _, network := range networks {
			i.Addresses = append(i.Addresses, netip.MustParsePrefix(network))
		}
		return i
	}
	interfaces := []control.Interface{
		on("eth0", 0, "192.168.1.5/24"),
		on(desktopAdapterName, net.FlagUp, "198.18.0.1/30"),
		on("br0", net.FlagUp, "192.168.0.1/16", "fe80::1/64"),
		on("wlan0", net.FlagUp, "192.168.1.6/24"),
	}
	for address, want := range map[string]string{
		"192.168.1.20": "wlan0",
		"192.168.7.7":  "br0",
		"fe80::2":      "br0",
		"198.18.0.2":   "",
		"203.0.113.7":  "",
	} {
		if got := interfaceOnNetworkOf(netip.MustParseAddr(address), interfaces); got != want {
			t.Errorf("%s leaves by %q, want %q", address, got, want)
		}
	}
}
