//go:build !no_xray && !windows

package core

import "github.com/glitch-vpn/libglitchcore/internal/xraydialer"

// The platform keeps the engine's own sockets outside the TUN (VpnService
// excludes the app on Android).
var xrayServerRoute, xrayDirectRoute xraydialer.SocketRoute
