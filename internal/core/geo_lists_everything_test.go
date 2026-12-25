//go:build !no_xray && !no_mihomo

package core

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// Under a block rule such a list ends every connection.
func TestStart_LeavesOutAListThatMatchesEverything(t *testing.T) {
	site := func(kind uint64, value string) map[string][]byte {
		return adsFile("geosite", geoSiteEntry(siteDomain, "ads.example"), geoSiteEntry(kind, value))
	}
	address := func(address []byte) map[string][]byte {
		return adsFile("geoip", geoAddressEntry([]byte{203, 0, 113, 0}, 24), protoBytes(1, address))
	}
	beside := map[string]readGeoList{"xray": xrayEngine{}.readGeoListBeside, "mihomo": mihomoEngine{}.readGeoListBeside}
	for name, file := range map[string]map[string][]byte{
		"empty entry":         adsFile("geosite", nil),
		"empty expression":    site(siteRegexp, ""),
		"dot":                 site(siteKeyword, "."),
		"any letter":          site(siteRegexp, "."),
		"anything":            site(siteRegexp, "^.*$"),
		"no prefix length":    address([]byte{192, 0, 2, 0}),
		"no prefix length v6": address(make([]byte, 16)),
	} {
		for _, engine := range []string{"xray", "mihomo"} {
			t.Run(engine+"/"+name, func(t *testing.T) {
				s, leftOut := startOverAdsList(t, engine, file)
				if want := slices.Collect(maps.Keys(file)); !slices.Equal(leftOut, want) {
					t.Fatalf("left out %v, want %v", leftOut, want)
				}
				kind, list, _ := routing.Classify(leftOut[0])
				if err := beside[engine](kind, list); err == nil {
					t.Error("a change of session that reads it beforehand takes it")
				}
				for _, flow := range [][2]string{{"news.example", ""}, {"", "198.51.100.7"}, {"", "2001:db8::7"}} {
					if got := targetOf(t, s, flow[0], flow[1]); got != "proxy" {
						t.Errorf("%s%s goes %s", flow[0], flow[1], got)
					}
				}
			})
		}
	}
}

// A wide list is still one of some sites.
func TestStart_KeepsAListThatMatchesMuch(t *testing.T) {
	for name, entry := range map[string][]byte{
		"one letter": geoSiteEntry(siteKeyword, "s"),
		"no dot":     geoSiteEntry(siteRegexp, "^[^.]*$"),
		"a zone":     geoSiteEntry(siteDomain, "example"),
	} {
		for _, engine := range []string{"xray", "mihomo"} {
			t.Run(engine+"/"+name, func(t *testing.T) {
				if _, leftOut := startOverAdsList(t, engine, adsFile("geosite", entry)); len(leftOut) != 0 {
					t.Errorf("left out %v", leftOut)
				}
			})
		}
	}
}

// mihomo reads "*" in a name as any label, and xray as the character.
func TestMihomoStart_LeavesOutAListWithAStarForAName(t *testing.T) {
	_, leftOut := startOverAdsList(t, "mihomo", adsFile("geosite", geoSiteEntry(siteDomain, "*")))
	if !slices.Equal(leftOut, []string{"geosite:ads"}) {
		t.Errorf("left out %v", leftOut)
	}
}

// adsFile is a geo file with the list ads, by that list's name in a rule.
func adsFile(kind string, entries ...[]byte) map[string][]byte {
	return map[string][]byte{kind + ":ads": geoFile(map[string][][]byte{"ads": entries})}
}

// startOverAdsList blocks what the list of adsFile holds.
func startOverAdsList(t *testing.T, engine string, file map[string][]byte) (*engineSession, []string) {
	t.Helper()
	if engine == "mihomo" {
		skipWhereMihomoRaces(t)
	}
	dir := mihomoSessionHome(t)
	var tiers string
	for list, content := range file {
		writeGeoFile(t, dir, strings.TrimSuffix(list, ":ads")+".dat", content)
		tiers = `[{"block":["` + list + `"]}]`
	}
	return startOverGeo(t, engine, dir, tiers)
}
