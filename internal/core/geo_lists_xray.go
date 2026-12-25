//go:build !no_xray

package core

import (
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
)

// readXrayGeoList reads the list from the folder applyGeoAssetsDir set.
func readXrayGeoList(kind routing.MatchKind, value string) error {
	if kind == routing.KindGeoSite {
		return instance.ReadGeoSite(value)
	}
	return instance.ReadGeoIP(value)
}

func (xrayEngine) readGeoListBeside(kind routing.MatchKind, value string) error {
	return readXrayGeoList(kind, value)
}
