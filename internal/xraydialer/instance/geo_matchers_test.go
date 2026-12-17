//go:build !no_xray

package instance

import (
	"testing"

	"github.com/xtls/xray-core/common/geodata"
)

// Nothing else in this package's tests asks for the private-range matchers, so
// a registry that cannot build one is reached only if they were not built at load.
func TestPrivateMatchersAreBuiltBeforeAnyRegistryIsReplaced(t *testing.T) {
	ip, domain := geodata.IPReg, geodata.DomainReg
	geodata.IPReg, geodata.DomainReg = nil, nil
	t.Cleanup(func() { geodata.IPReg, geodata.DomainReg = ip, domain })
	if geodata.GetPrivateIPMatcher() == nil || geodata.GetPrivateDomainMatcher() == nil {
		t.Fatal("a private matcher is missing")
	}
}

// Meaningful under -race: reading the registry beside a replacement.
func TestBuildIPMatcherBesideForgetGeoLists(t *testing.T) {
	rules, err := geodata.ParseIPRules([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			ForgetGeoLists()
		}
	}()
	for range 50 {
		if _, err := BuildIPMatcher(rules); err != nil {
			t.Error(err)
		}
	}
	<-done
}
