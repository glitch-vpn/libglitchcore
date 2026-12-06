//go:build !no_xray

package linkcheck

import "github.com/glitch-vpn/libglitchcore/internal/xrayconfig"

func checkXray(link, fingerprint string) (bool, error) {
	return xrayconfig.CheckLink(link, fingerprint)
}
