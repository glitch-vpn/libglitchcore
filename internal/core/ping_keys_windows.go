//go:build !no_mihomo

package core

import (
	"slices"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
)

func init() {
	usesTunnelKeys = func(link string) bool {
		keys := mihomoconfig.TunnelKeys(link)
		if len(keys) == 0 {
			return false
		}
		if sessionStarts() {
			return true // its links are not known here
		}
		ctl := globalController.Load()
		if ctl == nil {
			return false
		}
		session := ctl.current.Load() // once: a disconnect clears it
		if session == nil {
			return false
		}
		return slices.ContainsFunc(slices.Concat(session.links, session.opts.routing.DialedLinks()), func(own string) bool {
			return slices.ContainsFunc(mihomoconfig.TunnelKeys(own), func(pair [2]string) bool { return slices.Contains(keys, pair) })
		})
	}
}
