//go:build no_mihomo

package mihomoconfig

import "github.com/glitch-vpn/libglitchcore/internal/linkverdict"

func documentPath(link, name, fingerprint string) ([]map[string]any, error) {
	return nil, linkverdict.UnsupportedDocument()
}
