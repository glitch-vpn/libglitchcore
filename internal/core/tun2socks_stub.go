//go:build no_xray || !with_tun2socks

package core

type bridgeState struct{}

func (x *CoreController) stopTun2socks() {}
