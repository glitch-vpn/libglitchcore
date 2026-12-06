//go:build !no_mihomo

package linkcheck

import "github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"

func checkMihomo(link, fingerprint string) (bool, error) {
	return mihomoconfig.CheckLink(link, fingerprint)
}
