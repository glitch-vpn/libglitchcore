//go:build !no_mihomo

package core

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/memconservative"
	"github.com/metacubex/mihomo/component/geodata/router"
	"google.golang.org/protobuf/proto"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// loadMihomoGeoList loads the list where the config's rules take it from, so a
// list that loads is not loaded again. The caller holds mihomoParseMu.
func loadMihomoGeoList(kind routing.MatchKind, value string) error {
	if kind == routing.KindGeoSite {
		return readableSites(geodata.LoadGeoSiteMatcher(value))
	}
	if value == "lan" { // the local networks, which mihomo knows by itself
		return nil
	}
	return readableAddresses(geodata.LoadGeoIPMatcher(value))
}

func readableSites(matcher router.DomainMatcher, err error) error {
	if err == nil && routing.MatchesEverySite(matcher.ApplyDomain) {
		return errors.New("it matches every site")
	}
	return err
}

func readableAddresses(matcher router.IPMatcher, err error) error {
	if err == nil && routing.MatchesEveryAddress(matcher.Match) {
		return errors.New("it matches every address")
	}
	return err
}

// readGeoListBeside goes around mihomo's loader: the rules of the running
// session ask it for their lists at every flow, and it knows one folder.
func (mihomoEngine) readGeoListBeside(kind routing.MatchKind, value string) error {
	folder := os.Getenv(xrayAsset)
	if folder == "" {
		return errors.New("no geo folder")
	}
	if kind == routing.KindGeoSite {
		code, attributes, _ := strings.Cut(value, "@")
		raw, err := memconservative.Decode(filepath.Join(folder, "geosite.dat"), code)
		if err != nil {
			return err
		}
		var list router.GeoSite
		if err := proto.Unmarshal(raw, &list); err != nil {
			return err
		}
		for _, attribute := range strings.FieldsFunc(attributes, func(r rune) bool { return r == '@' }) {
			list.Domain = slices.DeleteFunc(list.Domain, func(domain *router.Domain) bool {
				return !geodata.BooleanMatcher(attribute).Match(domain)
			})
		}
		return readableSites(router.NewSuccinctMatcherGroup(list.Domain))
	}
	if value == "lan" {
		return nil
	}
	raw, err := memconservative.Decode(filepath.Join(folder, "geoip.dat"), value)
	if err != nil {
		return err
	}
	var list router.GeoIP
	if err := proto.Unmarshal(raw, &list); err != nil {
		return err
	}
	return readableAddresses(router.NewGeoIPMatcher(list.Cidr))
}
