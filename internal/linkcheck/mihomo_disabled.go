//go:build no_mihomo

package linkcheck

import "github.com/glitch-vpn/libglitchcore/internal/linkverdict"

func checkMihomo(_, _ string) (bool, error) {
	return false, linkverdict.New(linkverdict.NotInBuild, "mihomo is not in this build.")
}
