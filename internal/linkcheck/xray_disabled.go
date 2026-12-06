//go:build no_xray

package linkcheck

import "github.com/glitch-vpn/libglitchcore/internal/linkverdict"

func checkXray(_, _ string) (bool, error) {
	return false, linkverdict.New(linkverdict.NotInBuild, "Xray is not in this build.")
}
