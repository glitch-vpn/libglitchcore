//go:build !no_xray && !with_tun2socks

package core

// tunLayerState is what a session on the tunnel holds besides its instance.
type tunLayerState struct {
	xrayFlows *xrayTunHandler
}
