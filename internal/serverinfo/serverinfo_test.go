package serverinfo

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestDocumentIdentityVectors(t *testing.T) {
	data, err := os.ReadFile("../documentlink/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		ID, Link, Name string
		Identity       *Server
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		if v.Identity == nil {
			continue
		}
		t.Run(v.ID, func(t *testing.T) {
			want := *v.Identity
			want.Index, want.Name = 9, v.Name
			if got := FromLink(v.Link, 9); got != want {
				t.Error("server identity did not match the vector")
			}
		})
	}
}

func TestFromDocumentLink(t *testing.T) {
	for _, c := range []struct{ scheme, payload, protocol, host string }{
		{"mihomo", `[{"type":"ssr","server":"example.test","port":8443,"password":"secret"},{"server":"hop.test","port":123}]`, "ssr", "example.test"},
		{"mihomo", `[{"type":"socks5","server":"example.test","port":"8443"}]`, "socks", "example.test"},
		{"mihomo", `[{"type":"socks5","server":"example.test","port":8.443e3}]`, "socks", "example.test"},
		{"mihomo", `[{"Type":"socks5","server":"example.test","port":8443}]`, "", "example.test"},
		{"mihomo", `[{"type":"SOCKS5","server":"example.test","port":8443}]`, "", "example.test"},
		{"mihomo", `[{"type":"hysteria2","server":"example.test","port":443,"ports":"8443,8444"}]`, "hysteria2", "example.test"},
		{"xray", `[{"protocol":"vless","settings":{"vnext":[{"address":"2001:db8::1","port":8443,"id":"secret"}]}}]`, "vless", "2001:db8::1"},
		{"xray", `[{"protocol":"shadowsocks","settings":{"servers":[{"address":"example.test","port":8443}]}}]`, "ss", "example.test"},
		{"xray", `[{"protocol":"trojan","settings":{"address":"example.test","port":8443}}]`, "trojan", "example.test"},
	} {
		link := c.scheme + "://" + base64.RawURLEncoding.EncodeToString([]byte(c.payload)) + "#A%2BB"
		want := Server{Index: 9, Name: "A+B", Protocol: c.protocol, Host: c.host, Port: 8443}
		if got := FromLink(link, 9); got != want {
			t.Errorf("%s: got %+v, want %+v", c.protocol, got, want)
		}
	}
	if got := FromLink("xray://never-quote-this#name", 9); got != (Server{Index: 9}) {
		t.Error("malformed document exposed its payload as identity")
	}
}

func TestFromLink_Hysteria2Hopping(t *testing.T) {
	s := FromLink("HY2://p@[::1]:8443,9000-9010?mport=1000#A+B", 2)
	if s != (Server{Index: 2, Name: "A B", Host: "::1", Port: 8443, Protocol: "hysteria2"}) {
		t.Error("missing Hysteria2 identity with hopping ports")
	}
}

func TestFromLink_VLESS(t *testing.T) {
	s := FromLink("vless://uuid@de1.example.com:443?type=ws&security=tls#Frankfurt%20%231", 3)
	if s.Index != 3 || s.Protocol != "vless" {
		t.Fatalf("index/protocol = %d/%q", s.Index, s.Protocol)
	}
	if s.Host != "de1.example.com" || s.Port != 443 {
		t.Fatalf("host/port = %q/%d", s.Host, s.Port)
	}
	if s.Name != "Frankfurt #1" {
		t.Fatalf("name = %q, want decoded fragment", s.Name)
	}
}

// v2rayN-style remarks encode spaces as '+', which url.Parse leaves as-is.
func TestFromLink_PlusInFragment(t *testing.T) {
	s := FromLink("vless://u@a.example.com:443#%F0%9F%87%A9%F0%9F%87%AA+%7C+Germany", 0)
	if s.Name != "🇩🇪 | Germany" {
		t.Fatalf("name = %q", s.Name)
	}
}

func TestFromLink_Trojan(t *testing.T) {
	s := FromLink("trojan://pass@nl.example.com:8443#NL", 0)
	if s.Protocol != "trojan" || s.Host != "nl.example.com" || s.Port != 8443 || s.Name != "NL" {
		t.Fatalf("got %+v", s)
	}
}

func TestFromLink_SSPlain(t *testing.T) {
	s := FromLink("ss://aes-128-gcm:secret@ss.example.com:8388#SS", 0)
	if s.Protocol != "ss" || s.Host != "ss.example.com" || s.Port != 8388 || s.Name != "SS" {
		t.Fatalf("got %+v", s)
	}
}

func TestFromLink_SSLegacyBase64(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:secret@legacy.example.com:8388"))
	s := FromLink("ss://"+payload+"#Legacy", 1)
	if s.Host != "legacy.example.com" || s.Port != 8388 {
		t.Fatalf("legacy ss host/port = %q/%d", s.Host, s.Port)
	}
	if s.Name != "Legacy" {
		t.Fatalf("name = %q", s.Name)
	}
}

func TestFromLink_Hysteria2(t *testing.T) {
	for _, scheme := range []string{"hysteria2", "hy2"} {
		s := FromLink(scheme+"://auth@hy.example.com:443?sni=x#HY", 0)
		if s.Protocol != "hysteria2" {
			t.Fatalf("%s: protocol = %q", scheme, s.Protocol)
		}
		if s.Host != "hy.example.com" || s.Port != 443 {
			t.Fatalf("%s: host/port = %q/%d", scheme, s.Host, s.Port)
		}
	}
}

const wgINI = `[Interface]
PrivateKey = aaaa
Address = 10.0.0.2/32

[Peer]
PublicKey = bbbb
Endpoint = wg.example.com:51820
AllowedIPs = 0.0.0.0/0
`

func TestFromLink_AwgLinkAndINI(t *testing.T) {
	link := "awg://" + base64.RawURLEncoding.EncodeToString([]byte(wgINI)) + "#My%20WG"
	s := FromLink(link, 2)
	if s.Protocol != "awg" || s.Name != "My WG" {
		t.Fatalf("awg link: %+v", s)
	}
	if s.Host != "wg.example.com" || s.Port != 51820 {
		t.Fatalf("awg endpoint = %q:%d", s.Host, s.Port)
	}

	ini := FromLink(wgINI, 0)
	if ini.Protocol != "awg" || ini.Host != "wg.example.com" || ini.Port != 51820 || ini.Name != "" {
		t.Fatalf("raw ini: %+v", ini)
	}
}

func TestFromLink_GarbageStillYieldsEntry(t *testing.T) {
	s := FromLink("definitely not a link", 5)
	if s.Index != 5 {
		t.Fatalf("index = %d", s.Index)
	}
}

func TestFromLinks_SkipsEmptiesKeepsOrder(t *testing.T) {
	servers := FromLinks([]string{
		"",
		"vless://u@a.example.com:443#A",
		"   ",
		"trojan://p@b.example.com:443#B",
	})
	if len(servers) != 2 {
		t.Fatalf("len = %d", len(servers))
	}
	if servers[0].Index != 0 || servers[0].Name != "A" {
		t.Fatalf("first: %+v", servers[0])
	}
	if servers[1].Index != 1 || servers[1].Name != "B" {
		t.Fatalf("second: %+v", servers[1])
	}
}

func TestSelectionJSON(t *testing.T) {
	servers := FromLinks([]string{"vless://u@a.example.com:443#A", "vless://u@b.example.com:443#B"})
	sel := Selection{Engine: "xray", Strategy: "leastping", Total: 2, Servers: servers}
	s := servers[1]
	sel.Selected = &s
	got, err := sel.JSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"engine":"xray"`, `"strategy":"leastping"`, `"total":2`,
		`"selected":{"index":1`, `"host":"b.example.com"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("JSON %s missing %s", got, want)
		}
	}
}

func TestSelectionJSON_NoSelected(t *testing.T) {
	sel := Selection{Engine: "xray", Strategy: "random", Total: 2}
	got, err := sel.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "selected") {
		t.Fatalf("nil Selected should be omitted: %s", got)
	}
}

func TestFromLink_TUIC(t *testing.T) {
	s := FromLink("tuic://6f4b7a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b:pw@tuic.example.com:8443?congestion_control=bbr#TUIC", 0)
	if s.Protocol != "tuic" || s.Host != "tuic.example.com" || s.Port != 8443 || s.Name != "TUIC" {
		t.Fatalf("got %+v", s)
	}
	if s := FromLink("tuic://token@tuic.example.com?sni=x", 0); s.Port != 443 {
		t.Fatalf("port = %d, want 443 for a link that names none", s.Port)
	}
}

func TestFromLink_AnyTLS(t *testing.T) {
	s := FromLink("anytls://pw@anytls.example.com/?sni=x#Any%20TLS", 2)
	if s.Protocol != "anytls" || s.Host != "anytls.example.com" || s.Port != 443 || s.Name != "Any TLS" || s.Index != 2 {
		t.Fatalf("got %+v", s)
	}
}

func TestFromLink_VMess(t *testing.T) {
	payload := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"VM+1","add":"vm.example.com","port":8443,"id":"6f4b7a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b"}`))
	if s := FromLink("vmess://"+payload, 1); s.Protocol != "vmess" || s.Host != "vm.example.com" || s.Port != 8443 || s.Name != "VM+1" {
		t.Fatalf("shared JSON form: got %+v", s)
	}
	if s := FromLink("vmess://6f4b7a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b@vm.example.com:443?type=ws#VM+2", 0); s.Protocol != "vmess" || s.Host != "vm.example.com" || s.Port != 443 || s.Name != "VM 2" {
		t.Fatalf("URI form: got %+v", s)
	}
}

func TestFromLink_SSLegacyBase64SplitsHostAndPortLikeNetSplitHostPort(t *testing.T) {
	cases := []struct {
		name, plain, host string
		port              int
	}{
		{"IPv6", "aes-256-gcm:pass@[2001:db8::1]:8388", "2001:db8::1", 8388},
		{"IPv4", "aes-256-gcm:pass@192.0.2.7:8388", "192.0.2.7", 8388},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := FromLink("ss://"+base64.StdEncoding.EncodeToString([]byte(c.plain)), 0)
			if s.Host != c.host || s.Port != c.port {
				t.Fatalf("host/port = %q/%d, want %q/%d", s.Host, s.Port, c.host, c.port)
			}
		})
	}
}

// Made-up keys and credentials.
func TestFromLink_ProxiesAndWireGuardLinks(t *testing.T) {
	const (
		privateKey = "gTsOy/CY9QScEmonjo7Wt6yF7WxLJXOBgpd24MmUH0Y="
		publicKey  = "kVNWJ0pOFM11/p62BQNCmJQIffiVca8AipT6DTXxeVA="
	)
	cases := map[string]Server{
		"socks://YWxpY2U6czNjcmV0@203.0.113.7:1080#Home+Socks":                                     {Protocol: "socks", Host: "203.0.113.7", Port: 1080, Name: "Home Socks"},
		"socks5://alice:s3cret@socks.example.com:1081#S5":                                          {Protocol: "socks", Host: "socks.example.com", Port: 1081, Name: "S5"},
		"socks5h://Ym9iOj8/Pz8=@[2001:db8::7]:1082":                                                {Protocol: "socks", Host: "2001:db8::7", Port: 1082},
		"http://YWxpY2U6czNjcmV0@203.0.113.7:8080#Web":                                             {Protocol: "http", Host: "203.0.113.7", Port: 8080, Name: "Web"},
		"https://alice:s3cret@proxy.example.com:443?sni=x.example.com#TLS":                         {Protocol: "http", Host: "proxy.example.com", Port: 443, Name: "TLS"},
		"https://alice:s3cret@proxy.example.com:443?insecure=1#Refused":                            {Protocol: "http", Host: "proxy.example.com", Port: 443, Name: "Refused"},
		"wireguard://" + privateKey + "@wg.example.com:51820?publickey=" + publicKey + "#WARP+One": {Protocol: "awg", Host: "wg.example.com", Port: 51820, Name: "WARP One"},
		"wg://[2001:db8::1]:2408?pk=" + privateKey + "&pub=" + publicKey:                           {Protocol: "awg", Host: "2001:db8::1", Port: 2408},
	}
	for link, want := range cases {
		if got := FromLink(link, 0); got != want {
			t.Errorf("FromLink(%q) = %+v, want %+v", link, got, want)
		}
	}
}

func TestFromLinkReadsAPortLeftOutAs443(t *testing.T) {
	for _, link := range []string{"trojan://p@a.example.com", "hy2://p@a.example.com/?sni=x", "hysteria2://p@a.example.com"} {
		if s := FromLink(link, 0); s.Port != 443 {
			t.Errorf("%s: port = %d, want 443", link, s.Port)
		}
	}
}
