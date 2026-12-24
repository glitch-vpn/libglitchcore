//go:build !no_xray

package core

import (
	"context"
	"net/netip"

	xrayNet "github.com/xtls/xray-core/common/net"

	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

var xrayDirectRoute xraydialer.SocketRoute = xrayWayOut

// xrayWayOut binds a socket to the interface that leads to its destination now.
// With no such interface the dial is refused, since unbound it would enter the
// tunnel. A name left by the outbound, which resolves the ones it can, leaves by
// the default interface.
func xrayWayOut(_ context.Context, destination xrayNet.Destination) (xrayNet.Destination, string, error) {
	var address netip.Addr
	if destination.Address.Family().IsIP() {
		address, _ = netip.AddrFromSlice(destination.Address.IP())
	}
	name, err := interfaceOutside(address)
	return destination, name, err
}
