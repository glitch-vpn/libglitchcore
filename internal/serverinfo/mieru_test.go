//go:build !no_mihomo

package serverinfo

import (
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

func TestMieruSelection(t *testing.T) {
	const standard = "mieru://CigKBW90aGVyEgsKBWFsaWNlEgJwdxoSCgoxOTIuMC4yLjEwGgQIUBACCikKB2V4YW1wbGUSCwoFYWxpY2USAnB3GhEKCTE5Mi4wLjIuMRoECDUQAhIHZXhhbXBsZSAF"
	const simple = "mierus://alice:pw@[2001:db8::1]?profile=example&port=20000-20010&port=443&protocol=TCP&protocol=UDP#Example"
	pool := FromLinks([]string{standard + "#display", simple, "mieru://SECRET"})
	want := []Server{
		{Index: 0, Protocol: "mieru", Name: "example", Host: "192.0.2.1", Port: 53},
		{Index: 1, Protocol: "mieru", Name: "example", Host: "2001:db8::1", Port: 20000},
		{Index: 2, Protocol: "mieru"},
	}
	if len(pool) != len(want) {
		t.Fatal("lost a pool entry")
	}
	for i, s := range pool {
		if s != want[i] {
			t.Errorf("wrong identity at %d", i)
		}
	}
	if strings.Contains(logfmt.Scrub(simple), "2001:db8") {
		t.Error("simple link exposed")
	}
}
