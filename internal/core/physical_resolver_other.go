//go:build !windows

package core

import "net"

func systemResolverIsTunneled() bool { return false }

// outsideDialer needs no interface: the platform keeps the engine's own sockets
// outside the TUN (VpnService excludes the app on Android).
func outsideDialer() (*net.Dialer, error) { return &net.Dialer{}, nil }
