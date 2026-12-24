//go:build no_xray

package xrayconfig

import "github.com/glitch-vpn/libglitchcore/internal/linkverdict"

func (*BuildResult) addDocument(_, _, _ string, _ dialResolver) (string, error) {
	return "", linkverdict.UnsupportedDocument()
}
