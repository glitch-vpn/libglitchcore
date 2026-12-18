//go:build no_mihomo && (no_xray || with_tun2socks)

package core

type tunnelState struct{}

func (x *CoreController) closeTunnel() {}
