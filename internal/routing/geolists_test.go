package routing

import (
	"reflect"
	"strings"
	"testing"
)

func TestWithoutGeoLists(t *testing.T) {
	profile := func() Profile {
		return Profile{Mode: ModeDirectAll, Tiers: []Tier{
			{
				Block:  []string{"geosite:Bad", "domain:ads.example", "geoip:good"},
				Direct: []string{"geoip:!bad", "geosite:good@cn"},
				Proxy:  []string{"geosite:bad", "10.0.0.1"},
				Routes: []Route{
					{Match: []string{"geosite:bad", "geoip:bad"}, To: "server"},
					{Match: []string{"geosite:good", "geosite:bad@ads"}, To: "chain"},
				},
			},
			{Block: []string{"geosite:bad", "keyword:geosite"}},
		}}
	}
	given := profile()
	var asked []string
	got, leftOut := given.WithoutGeoLists(func(_ MatchKind, value string) bool {
		asked = append(asked, value)
		return !strings.Contains(value, "bad")
	})
	want := Profile{Mode: ModeDirectAll, Tiers: []Tier{
		{
			Block:  []string{"domain:ads.example", "geoip:good"},
			Direct: []string{"geosite:good@cn"},
			Proxy:  []string{"10.0.0.1"},
			Routes: []Route{{Match: []string{"geosite:good"}, To: "chain"}},
		},
		{Block: []string{"keyword:geosite"}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("profile %+v, want %+v", got, want)
	}
	if want := []string{"geosite:bad", "geoip:bad", "geosite:bad@ads"}; !reflect.DeepEqual(leftOut, want) {
		t.Errorf("left out %v, want %v", leftOut, want)
	}
	if want := []string{"bad", "good", "bad", "good@cn", "good", "bad@ads"}; !reflect.DeepEqual(asked, want) {
		t.Errorf("asked for %v, want each list once: %v", asked, want)
	}
	if !reflect.DeepEqual(given, profile()) {
		t.Errorf("the given profile was changed: %+v", given)
	}
}
