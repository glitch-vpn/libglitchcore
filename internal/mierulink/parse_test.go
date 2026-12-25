//go:build !no_mihomo

package mierulink

import (
	"strings"
	"testing"

	"github.com/enfein/mieru/v3/pkg/appctl"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

func TestMieruBounds(t *testing.T) {
	const link = "mierus://alice:pw@one.example?profile=one&port=53&protocol=TCP"
	p, err := appctl.URLToClientProfile(link)
	if err != nil {
		t.Fatal("bad fixture")
	}
	config := &pb.ClientConfig{Profiles: []*pb.ClientProfile{p}}
	encode := func() string {
		s, err := appctl.ClientConfigToURL(config)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s, err := Parse(encode() + "#label"); err != nil || s.Name != "one" || s.Host != "one.example" || s.Port != 53 {
		t.Error("sole profile not selected")
	}
	reject := func(s string) {
		t.Helper()
		if _, err := Parse(s); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Error("missing safe refusal")
		}
	}
	for _, query := range []string{"&mtu=4294968696", "&multiplexing=SECRET", "&handshake-mode=SECRET"} {
		reject(link + query)
	}
	if _, err := Parse(strings.Replace(link, "port=53", "port=49152-65535", 1)); err != nil {
		t.Error("lost a 16384-port range")
	}
	reject(strings.Replace(link, "port=53", "port=1-16385", 1))
	many := link + strings.Repeat("&port=1-65535&protocol=UDP", 1000)
	if s, err := Parse(many); err != nil || s.Port != 53 || s.Transport != "TCP" {
		t.Error("the bindings after the first cost the server")
	}
	reject(link + "&note=" + strings.Repeat("x", 64<<10))
	config.ActiveProfile = proto.String("SECRET")
	reject(encode())
	config.ActiveProfile = nil
	b := p.Servers[0].PortBindings[0]
	b.Port = nil
	for _, r := range []string{"0-1", "1-65536", "4294967297-4294967298", "65535-1"} {
		b.PortRange = proto.String(r)
		reject(encode())
	}
	b.PortRange = proto.String("65535-65535")
	if s, err := Parse(encode()); err != nil || s.Port != 65535 {
		t.Error("lost last valid port")
	}
	for _, h := range []string{"a..b", "a@b", "bad\nhost", "a%0Ab", "one.example:443", "https://example.com"} {
		p.Servers[0].DomainName = proto.String(h)
		reject(encode())
	}
}
