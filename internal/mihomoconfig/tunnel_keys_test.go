//go:build !no_mihomo

package mihomoconfig

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestTunnelKeysAreTheSameHoweverTheLinkIsWritten(t *testing.T) {
	const private, public = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	ini := "[Interface]\nPrivateKey = " + private + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + public + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n"
	link := "wireguard://" + url.QueryEscape(private) + "@home.test:51820?publickey=" + url.QueryEscape(public) + "&address=10.0.0.2/32#home"
	twoPeers := ini + "[Peer]\nPublicKey = " + private + "\nAllowedIPs = 10.9.0.0/16\nEndpoint = 192.0.2.2:51820\n"
	want := TunnelKeys(ini)
	if len(want) != 1 {
		t.Fatalf("%q", want)
	}
	if got := TunnelKeys(link); !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
	if got := TunnelKeys(twoPeers); len(got) != 2 || !slices.Contains(got, want[0]) {
		t.Errorf("two servers: %q", got)
	}
	if other := TunnelKeys(strings.Replace(ini, public, private, 1)); slices.Equal(other, want) {
		t.Error("another server's tunnel has the same keys")
	}
	if keys := TunnelKeys("trojan://pw@home.test:443"); keys != nil {
		t.Errorf("trojan has %q", keys)
	}
}
