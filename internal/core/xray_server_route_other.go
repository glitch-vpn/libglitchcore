//go:build !no_xray && !windows

package core

import (
	"context"

	xrayNet "github.com/xtls/xray-core/common/net"

	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

// The platform keeps the engine's own sockets outside the TUN (VpnService
// excludes the app on Android).
var xrayDirectRoute xraydialer.SocketRoute

func xrayWayOut(_ context.Context, destination xrayNet.Destination) (xrayNet.Destination, string, error) {
	return destination, "", nil
}
