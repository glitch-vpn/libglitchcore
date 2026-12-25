package routing

import (
	"slices"
	"strings"
)

// WithoutGeoLists is the profile without the geosite: and geoip: entries of
// lists that readable refuses, and those lists by GeoListName, each once and in
// the order met. readable is asked once for a list, with no "!" in front of a
// geoip code: the entry and its reverse read the same list.
func (p Profile) WithoutGeoLists(readable func(kind MatchKind, value string) bool) (Profile, []string) {
	var leftOut []string
	asked := map[string]bool{}
	keep := func(matchers []string) []string {
		return slices.DeleteFunc(slices.Clone(matchers), func(matcher string) bool {
			kind, value, ok := Classify(matcher)
			if !ok || kind != KindGeoSite && kind != KindGeoIP {
				return false
			}
			if kind == KindGeoIP {
				value = strings.TrimPrefix(value, "!")
			}
			name := GeoListName(kind, value)
			reads, known := asked[name]
			if !known {
				reads = readable(kind, value)
				asked[name] = reads
				if !reads {
					leftOut = append(leftOut, name)
				}
			}
			return !reads
		})
	}
	p.Tiers = slices.Clone(p.Tiers)
	for i, tier := range p.Tiers {
		tier.Block, tier.Direct, tier.Proxy = keep(tier.Block), keep(tier.Direct), keep(tier.Proxy)
		var routes []Route
		for _, route := range tier.Routes {
			if route.Match = keep(route.Match); len(route.Match) > 0 {
				routes = append(routes, route)
			}
		}
		tier.Routes = routes
		p.Tiers[i] = tier
	}
	return p, leftOut
}

// GeoListName is a list as a rule names it, its attributes included.
func GeoListName(kind MatchKind, value string) string {
	if kind == KindGeoIP {
		return "geoip:" + value
	}
	return "geosite:" + value
}
