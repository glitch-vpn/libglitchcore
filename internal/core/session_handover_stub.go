//go:build with_tun2socks || (no_xray && no_mihomo)

package core

// sessionSwapSupported: the tun2socks bridge belongs to the session that
// started it.
const sessionSwapSupported = false

type handoverState struct{}

func sameTunnel(_, _ engineOpts) bool { return false }

func (x *CoreController) handOver(*sessionChange, *engineSession, *engineSession) error {
	return errChangeOvertaken
}

func (x *CoreController) endRetiredSessions() {}
