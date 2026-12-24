//go:build !no_xray && !no_mihomo

package linkcheck

import (
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
)

// The server info names a server as the client shows it. mihomo's own name for
// the proxy keeps its reading: a client maps mihomo's log lines back by it.
func TestAServerIsNamedAsItsLinkWritesIt(t *testing.T) {
	for _, base := range []string{
		"ss://aes-256-gcm:pw@192.0.2.1:8388",
		"trojan://pw@192.0.2.1:443",
		"socks5://alice:pw@192.0.2.1:1080",
	} {
		for fragment, want := range map[string]struct{ info, proxy string }{
			"A%20B+C":               {"A B+C", "A B C"},
			"Paris+%2B+Lyon":        {"Paris + Lyon", "Paris   Lyon"},
			"Paris%25":              {"Paris%", "Paris"},
			"Paris%25%20%":          {"Paris% %", "proxy-0"},
			"%D0%9F%D0%B0%20\u0440": {"\u041f\u0430 \u0440", "\u041f\u0430 \u0440"},
		} {
			link := base + "#" + fragment
			info := serverinfo.FromLink(link, 0).Name
			proxy := mihomoconfig.ProxyNames([]string{link})[0]
			if info != want.info || proxy != want.proxy {
				t.Errorf("%s: server info %q, proxy %q, want %+v", link, info, proxy, want)
			}
		}
	}
}

// mihomo alone carries the method that takes no password.
func TestShadowsocksWithoutEncryptionTakesNoPassword(t *testing.T) {
	got := Check(Request{Links: []string{"ss://none:@192.0.2.1:8388"}}).Results[0]
	if !got.Mihomo.Carried || got.Xray.Code != linkverdict.Unsupported {
		t.Errorf("xray %+v, mihomo %+v", got.Xray, got.Mihomo)
	}
}
