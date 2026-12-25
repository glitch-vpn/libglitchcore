//go:build no_mihomo

package mierulink

import "github.com/glitch-vpn/libglitchcore/internal/linkverdict"

// Keep the GPL reader out of Xray-only builds.
func Parse(string) (Server, error) {
	return Server{}, linkverdict.New(linkverdict.NotInBuild, "mieru is not in this build")
}
