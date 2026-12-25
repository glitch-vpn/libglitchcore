package instance

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	_ "unsafe" // go:linkname

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"google.golang.org/protobuf/proto"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

//go:linkname findGeoList github.com/xtls/xray-core/common/geodata.find
func findGeoList(file io.Reader, code []byte, readBody bool, size int64) ([]byte, error)

// ReadGeoSite says why xray cannot start with a list of geosite.dat. It skips an
// entry it cannot use, so that is a list that does not decode, or one with a
// zero byte in a name: the hash of its table does not see the byte, and the name
// collides with the one without it. A list that matches every site is refused
// as well (routing.MatchesEverySite).
func ReadGeoSite(code string) error {
	rules, err := geodata.ParseDomainRules([]string{"geosite:" + code}, geodata.Domain_Substr)
	if err != nil {
		return err
	}
	rule := rules[0].GetGeosite()
	if rule == nil {
		return errors.New("not a geosite list")
	}
	var list geodata.GeoSite
	if err := decodeGeoList(rule.File, rule.Code, &list); err != nil {
		return err
	}
	attributes := geodata.NewAllAttrsMatcher(rule.Attrs)
	for _, domain := range list.Domain {
		if attributes != nil && !attributes.Match(domain) {
			continue
		}
		if strings.Contains(domain.Value, "\x00") {
			return errors.New("a name with a zero byte")
		}
		if routing.MatchesEverySite(matcherOf(domain)) {
			return errors.New("it matches every site")
		}
	}
	return nil
}

// matcherOf is what a keyword or an expression matches. A name matches itself
// and what is under it at most, and xray skips an expression that is not one.
func matcherOf(domain *geodata.Domain) func(string) bool {
	switch domain.Type {
	case geodata.Domain_Substr:
		return func(name string) bool { return strings.Contains(name, strings.ToLower(domain.Value)) }
	case geodata.Domain_Regex:
		if expression, err := regexp.Compile(domain.Value); err == nil {
			return expression.MatchString
		}
	}
	return func(string) bool { return false }
}

// ReadGeoIP is ReadGeoSite for a list of geoip.dat.
func ReadGeoIP(code string) error {
	rules, err := geodata.ParseIPRules([]string{"geoip:" + code})
	if err != nil {
		return err
	}
	rule := rules[0].GetGeoip()
	if rule == nil {
		return errors.New("not a geoip list")
	}
	var list geodata.GeoIP
	if err := decodeGeoList(rule.File, rule.Code, &list); err != nil {
		return err
	}
	for _, entry := range list.Cidr {
		if address, ok := netip.AddrFromSlice(entry.Ip); ok && entry.Prefix == 0 {
			return fmt.Errorf("%s/0 matches every address", address)
		}
	}
	return nil
}

// decodeGeoList goes around xray's loaders, which collect the garbage of the
// whole process twice for each list.
func decodeGeoList(file, code string, list proto.Message) error {
	opened, size, err := filesystem.OpenAsset(file)
	if err != nil {
		return err
	}
	defer opened.Close()
	body, err := findGeoList(opened, []byte(code), true, size)
	if err != nil {
		return err
	}
	return proto.Unmarshal(body, list)
}
