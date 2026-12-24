//go:build !no_xray

package xrayconfig

import "testing"

// A name is no part of what makes a server chainable.
func TestChainableOnXrayReadsTheSchemeAlone(t *testing.T) {
	for link, want := range map[string]bool{
		"ss://aes-256-gcm:pw@192.0.2.1:8388#50%": true,
		"SS://aes-256-gcm:pw@192.0.2.1:8388":     true,
		"hy2://pw@192.0.2.1:443":                 false,
	} {
		if got := chainableOnXray(link); got != want {
			t.Errorf("%s: %v, want %v", link, got, want)
		}
	}
}
