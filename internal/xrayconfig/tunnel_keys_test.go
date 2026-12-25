//go:build !no_xray

package xrayconfig

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
)

func TestTunnelKeysOfAStoredWireGuardServer(t *testing.T) {
	private, public := slices.Repeat([]byte{1}, 32), slices.Repeat([]byte{2}, 32)
	link := storedXray(`{"protocol":"wireguard","settings":{"address":["10.0.0.2/32"],"secretKey":"` + hex.EncodeToString(private) + `","peers":[{"publicKey":"` + base64.StdEncoding.EncodeToString(public) + `","endpoint":"home.test:51820"}]}}`)
	want := []string{awgconfig.KeyPair(base64.StdEncoding.EncodeToString(private), hex.EncodeToString(public))}
	if got := TunnelKeys(link); !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if got := TunnelKeys(poolLink); got != nil {
		t.Errorf("a VLESS link has %q", got)
	}
}
