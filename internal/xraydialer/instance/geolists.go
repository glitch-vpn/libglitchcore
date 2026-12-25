package instance

import (
	"errors"
	"io"
	"strings"
	_ "unsafe" // go:linkname

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"google.golang.org/protobuf/proto"
)

//go:linkname findGeoList github.com/xtls/xray-core/common/geodata.find
func findGeoList(file io.Reader, code []byte, readBody bool, size int64) ([]byte, error)

// ReadGeoSite says why xray cannot start with a list of geosite.dat. It skips an
// entry it cannot use, so that is a list that does not decode, or one with a
// zero byte in a name: the hash of its table does not see the byte, and the name
// collides with the one without it.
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
		if strings.Contains(domain.Value, "\x00") && (attributes == nil || attributes.Match(domain)) {
			return errors.New("a name with a zero byte")
		}
	}
	return nil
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
	return decodeGeoList(rule.File, rule.Code, &geodata.GeoIP{})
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
