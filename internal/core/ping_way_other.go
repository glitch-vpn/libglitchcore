//go:build !windows

package core

import "github.com/glitch-vpn/libglitchcore/internal/pinger"

// pingWay is nil: the platform keeps the app's sockets outside the tunnel.
var pingWay = func() *pinger.Way { return nil }
