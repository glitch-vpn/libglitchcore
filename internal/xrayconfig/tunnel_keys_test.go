//go:build !no_xray

package xrayconfig

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
)

func TestADocumentsTunnelKeysAreFoundBehindARelayToo(t *testing.T) {
	private, public := strings.Repeat("k", 32), strings.Repeat("p", 32)
	tunnel := func(write func([]byte) string) string {
		return fmt.Sprintf(`{"protocol":"WireGuard","settings":{"address":["10.0.0.2/32"],"secretKey":%q,"peers":[{"publicKey":%q,"endpoint":"192.0.2.1:51820"}]}}`,
			write([]byte(private)), write([]byte(public)))
	}
	const relay = `{"protocol":"vless","settings":{"vnext":[{"address":"192.0.2.2","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls"}}`
	inTheClear := strings.NewReplacer("192.0.2.2", "relay.example.com", `"security":"tls"`, `"security":"none"`).Replace(relay)
	inBase64 := tunnel(base64.StdEncoding.EncodeToString)
	want := [][2]string{{private, public}}
	for name, c := range map[string]struct {
		outbounds string
		want      [][2]string
	}{
		"alone":          {inBase64, want},
		"keys in hex":    {tunnel(hex.EncodeToString), want},
		"behind a relay": {inBase64 + "," + relay, want},
		"behind a relay in the clear, whose name may be a private address's": {inBase64 + "," + inTheClear, want},
		"no tunnel": {relay, nil},
	} {
		link, err := documentlink.Encode(documentlink.Xray, "", []byte("["+c.outbounds+"]"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := BuildConfigPreResolvedBy([]string{link}, BalancerOptions{}, RoutingProfile{}, InstanceLogLevel, func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.IPv4(192, 168, 1, 1)}, nil
		}); err != nil {
			t.Errorf("no session has it: %s: %v", name, err)
		}
		if got := TunnelKeys(link); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := TunnelKeys("wireguard://key@home.test:51820"); got != nil {
		t.Errorf("a link that is no document: %q", got)
	}
}
