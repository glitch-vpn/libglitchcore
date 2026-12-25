//go:build !no_mihomo

package core

import (
	"github.com/metacubex/mihomo/component/geodata"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// loadMihomoGeoList loads the list where the config's rules take it from, so a
// list that loads is not loaded again. The caller holds mihomoParseMu.
func loadMihomoGeoList(kind routing.MatchKind, value string) error {
	if kind == routing.KindGeoSite {
		_, err := geodata.LoadGeoSiteMatcher(value)
		return err
	}
	if value == "lan" { // the local networks, which mihomo knows by itself
		return nil
	}
	_, err := geodata.LoadGeoIPMatcher(value)
	return err
}
