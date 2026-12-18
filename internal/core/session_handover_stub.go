//go:build with_tun2socks || (no_xray && no_mihomo)

package core

const sessionSwapSupported = false

func sameTunnel(_, _ engineOpts) bool { return false }

func (x *CoreController) runChange(*sessionChange, *engineSession, changingEngine) {}
