package mihomoconfig

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
)

// Made-up keys.
const (
	wgPrivateKey = "gTsOy/CY9QScEmonjo7Wt6yF7WxLJXOBgpd24MmUH0Y="
	wgPublicKey  = "kVNWJ0pOFM11/p62BQNCmJQIffiVca8AipT6DTXxeVA="
)

func TestWireGuardLinks_ReachMihomosWireGuardOutbound(t *testing.T) {
	esc := url.QueryEscape
	cases := []struct {
		name, link string
		want       map[string]any
		awg        map[string]any
		proxyName  string
	}{
		{
			name: "v2rayNG with reserved bytes",
			link: "wireguard://" + esc(wgPrivateKey) + "@203.0.113.7:2408?publickey=" + esc(wgPublicKey) +
				"&reserved=12,34,56&address=" + esc("172.16.0.2/32,2606:4700:110:8a36::2/128") + "&mtu=1280#WARP+One",
			want: map[string]any{"server": "203.0.113.7", "port": 2408, "reserved": []int{12, 34, 56}, "mtu": 1280,
				"ip": "172.16.0.2", "ipv6": "2606:4700:110:8a36::2"},
			proxyName: "WARP One",
		},
		{
			name: "v2rayNG's all-zero reserved sends none",
			link: "wireguard://" + esc(wgPrivateKey) + "@203.0.113.7:2408?publickey=" + esc(wgPublicKey) + "&reserved=0,0,0&address=172.16.0.2/32",
			want: map[string]any{"ip": "172.16.0.2"},
		},
		{
			name: "Hiddify wg:// with AmneziaWG keys",
			link: "wg://203.0.113.7:51820?pk=" + wgPrivateKey + "&pub=" + wgPublicKey + "&ip=10.8.0.2&keepalive=25&jc=4&jmin=40&jmax=70&s1=15&h1=100-200&i1=<b+0xf6ab>",
			want: map[string]any{"ip": "10.8.0.2", "persistent-keepalive": 25},
			awg:  map[string]any{"jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "h1": "100-200", "i1": "<b 0xf6ab>"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := ProxyMapFromLink(c.link)
			if err != nil {
				t.Fatalf("ProxyMapFromLink: %v", err)
			}
			if p["type"] != "wireguard" || p["private-key"] != wgPrivateKey || p["public-key"] != wgPublicKey {
				t.Fatalf("proxy = %v", p)
			}
			for k, v := range c.want {
				if !reflect.DeepEqual(p[k], v) {
					t.Errorf("%s = %v, want %v", k, p[k], v)
				}
			}
			if _, ok := c.want["reserved"]; !ok && p["reserved"] != nil {
				t.Errorf("reserved = %v, want none", p["reserved"])
			}
			opt, _ := p["amnezia-wg-option"].(map[string]any)
			if c.awg == nil && opt != nil {
				t.Errorf("amnezia-wg-option = %v, want plain WireGuard", opt)
			}
			for k, v := range c.awg {
				if opt[k] != v {
					t.Errorf("amnezia-wg-option[%s] = %v, want %v", k, opt[k], v)
				}
			}
			if _, err := BuildConfig([]string{c.link}, Inbound{MixedPort: 17890}, Options{}, routing.Profile{}); err != nil {
				t.Fatalf("mihomo refuses the proxy: %v", err)
			}
			if c.proxyName != "" {
				if names := ProxyNames([]string{c.link}); names[0] != c.proxyName {
					t.Errorf("name = %q, want %q", names[0], c.proxyName)
				}
			}
		})
	}
}

const twoPeerINI = "[Interface]\nPrivateKey = " + wgPrivateKey + "\nAddress = 10.0.0.2/32\n\n" +
	"[Peer]\nPublicKey = " + wgPublicKey + "\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 10.1.0.0/16\nPersistentKeepalive = 25\n\n" +
	"[Peer]\nPublicKey = " + wgPrivateKey + "\nPresharedKey = " + wgPublicKey + "\nEndpoint = 198.51.100.9:2408\n" +
	"AllowedIPs = 0.0.0.0/0, ::/0\nReserved = 7,8,9\nPersistentKeepalive = 15\n"

// Every [Peer] reaches mihomo's peers option, and the outbound's server and
// the server event both name the peer that carries the default route.
func TestWireGuardConfig_EveryPeerReachesMihomo(t *testing.T) {
	p, err := ProxyMapFromLink(twoPeerINI)
	if err != nil {
		t.Fatalf("ProxyMapFromLink: %v", err)
	}
	peers, _ := p["peers"].([]map[string]any)
	if len(peers) != 2 {
		t.Fatalf("peers = %v, want two", p["peers"])
	}
	want := []map[string]any{
		{"server": "203.0.113.7", "port": 51820, "public-key": wgPublicKey, "allowed-ips": []string{"10.1.0.0/16"}},
		{"server": "198.51.100.9", "port": 2408, "public-key": wgPrivateKey, "pre-shared-key": wgPublicKey,
			"allowed-ips": []string{"0.0.0.0/0", "::/0"}, "reserved": []int{7, 8, 9}},
	}
	if !reflect.DeepEqual(peers, want) {
		t.Errorf("peers = %v\nwant %v", peers, want)
	}
	if p["server"] != "198.51.100.9" || p["port"] != 2408 {
		t.Errorf("server = %v:%v, want the peer with the default route", p["server"], p["port"])
	}
	if p["persistent-keepalive"] != 15 {
		t.Errorf("persistent-keepalive = %v, want the shortest, 15", p["persistent-keepalive"])
	}
	if _, ok := p["public-key"]; ok {
		t.Errorf("public-key = %v at the top level beside peers", p["public-key"])
	}
	if _, err := BuildConfig([]string{twoPeerINI}, Inbound{MixedPort: 17890}, Options{}, routing.Profile{}); err != nil {
		t.Fatalf("mihomo refuses the proxy: %v", err)
	}
	if got := serverinfo.FromLink(twoPeerINI, 0); got.Host != p["server"] || got.Port != p["port"] {
		t.Errorf("server event = %s:%d, dialled %v:%v", got.Host, got.Port, p["server"], p["port"])
	}
}

func TestWireGuardConfig_SeveralPeersNeedAllowedIPs(t *testing.T) {
	ini := "[Interface]\nPrivateKey = " + wgPrivateKey + "\nAddress = 10.0.0.2/32\n\n" +
		"[Peer]\nPublicKey = " + wgPublicKey + "\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 10.1.0.0/16\n\n" +
		"[Peer]\nPublicKey = " + wgPublicKey + "\nEndpoint = 198.51.100.9:2408\n"
	_, err := ProxyMapFromLink(ini)
	if err == nil || !strings.Contains(err.Error(), "peer 2") || !strings.Contains(err.Error(), "AllowedIPs") {
		t.Fatalf("err = %v, want a refusal naming peer 2 and AllowedIPs", err)
	}
}

func TestWireGuardConfig_KeepaliveSpellings(t *testing.T) {
	firstPeer, _, _ := strings.Cut(twoPeerINI, "\n\n[Peer]\nPublicKey = "+wgPrivateKey)
	for _, tt := range []struct {
		value string
		want  any
	}{
		{"off", nil},
		{"oFf", nil},
		{"off # disabled", nil},
		{"0", nil},
		{"-0", nil},
		{"+25", 25},
		{"0025", 25},
		{"25 # seconds", 25},
		{"+25 - 30", 25},
	} {
		t.Run(tt.value, func(t *testing.T) {
			ini := strings.Replace(firstPeer, "PersistentKeepalive = 25", "PersistentKeepalive = "+tt.value, 1)
			proxy, err := ProxyMapFromLink(ini)
			if err != nil {
				t.Fatal(err)
			}
			if got := proxy["persistent-keepalive"]; got != tt.want {
				t.Errorf("persistent-keepalive = %v, want %v", got, tt.want)
			}
		})
	}
}

// Each AmneziaWG key a raw config or an awg:// link carries reaches mihomo
// the same way through a wg:// link.
func TestWireGuardLinks_CarryEveryAmneziaWGKey(t *testing.T) {
	cases := []struct{ query, ini, value string }{
		{"jc", "Jc", "4"}, {"jmin", "Jmin", "40"}, {"jmax", "Jmax", "70"},
		{"s1", "S1", "15"}, {"s2", "S2", "18"}, {"s3", "S3", "20"}, {"s4", "S4", "23"},
		{"h1", "H1", "100-200"}, {"h2", "H2", "300-400"}, {"h3", "H3", "500-600"}, {"h4", "H4", "700-800"},
		{"i1", "I1", "<b 0xf6ab>"}, {"i2", "I2", "<r 10>"}, {"i3", "I3", "<r 11>"}, {"i4", "I4", "<r 12>"}, {"i5", "I5", "<r 13>"},
		{"j1", "J1", "<r 30>"}, {"j2", "J2", "<r 31>"}, {"j3", "J3", "<r 32>"}, {"itime", "Itime", "5"},
		{"headerprotectionkey", "HeaderProtectionKey", "13BhOBYHDAUF1VgW2f3cb4dXGHSSSCwSk5YeuSP6OSU="},
		{"contentpaddingaddition", "ContentPaddingAddition", "0-64"},
		{"rekeyaftertime", "RekeyAfterTime", "120-180"},
		{"rekeytimeout", "RekeyTimeout", "5-10"},
		{"rejectaftertime", "RejectAfterTime", "180-240"},
		{"keepalivetimeout", "KeepaliveTimeout", "10-20"},
		{"maxhandshakeattempts", "MaxHandshakeAttempts", "15-20"},
		{"randomtrailers", "RandomTrailers", "on"},
		{"disablecookies", "DisableCookies", "0"},
	}
	const peer = "\n\n[Peer]\nPublicKey = " + wgPublicKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.7:51820\n"
	for _, c := range cases {
		t.Run(c.query, func(t *testing.T) {
			// The device wants junk packet indices to run from 1 without a gap.
			lowerQuery, lowerINI := "", ""
			if len(c.query) == 2 && (c.query[0] == 'i' || c.query[0] == 'j') && c.query[1] >= '1' && c.query[1] <= '5' {
				for n := '1'; n < rune(c.query[1]); n++ {
					lowerQuery += "&" + c.query[:1] + string(n) + "=<r+4>"
					lowerINI += strings.ToUpper(c.query[:1]) + string(n) + " = <r 4>\n"
				}
			}
			if c.query == "headerprotectionkey" { // needs all four paddings
				lowerQuery, lowerINI = "&s1=12&s2=12&s3=12&s4=12", "S1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\n"
			}
			link := "wg://203.0.113.7:51820?pk=" + wgPrivateKey + "&pub=" + wgPublicKey + "&ip=10.8.0.2" + lowerQuery + "&" +
				c.query + "=" + strings.ReplaceAll(c.value, " ", "+")
			ini := "[Interface]\nPrivateKey = " + wgPrivateKey + "\nAddress = 10.8.0.2/32\n" + lowerINI + c.ini + " = " + c.value + peer

			fromLink, err := ProxyMapFromLink(link)
			if err != nil {
				t.Fatalf("link: %v", err)
			}
			fromINI, err := ProxyMapFromLink(ini)
			if err != nil {
				t.Fatalf("INI: %v", err)
			}
			opt, _ := fromLink["amnezia-wg-option"].(map[string]any)
			if len(opt) == 0 {
				t.Fatalf("the link dropped %s: %v", c.query, fromLink)
			}
			if !reflect.DeepEqual(opt, fromINI["amnezia-wg-option"]) {
				t.Errorf("link option = %v, INI option = %v", opt, fromINI["amnezia-wg-option"])
			}
		})
	}
}

func TestWireGuardConfig_ServerIsThePeerWithTheWidestAllowedIPs(t *testing.T) {
	ini := "[Interface]\nPrivateKey = " + wgPrivateKey + "\nAddress = 10.0.0.2/32\n\n" +
		"[Peer]\nPublicKey = " + wgPublicKey + "\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 10.1.0.0/16\n\n" +
		"[Peer]\nPublicKey = " + wgPrivateKey + "\nEndpoint = 198.51.100.9:2408\nAllowedIPs = 10.0.0.0/8\n"
	p, err := ProxyMapFromLink(ini)
	if err != nil {
		t.Fatalf("ProxyMapFromLink: %v", err)
	}
	if p["server"] != "198.51.100.9" || p["port"] != 2408 {
		t.Errorf("server = %v:%v, want the /8 peer", p["server"], p["port"])
	}
	if got := serverinfo.FromLink(ini, 0); got.Host != p["server"] || got.Port != p["port"] {
		t.Errorf("server event = %s:%d, dialled %v:%v", got.Host, got.Port, p["server"], p["port"])
	}
}

// WireGuard merges two [Peer] sections of one public key into one peer that
// keeps the last endpoint, so the config says something it does not do.
func TestWireGuardConfig_RefusesDuplicatePublicKeys(t *testing.T) {
	ini := "[Interface]\nPrivateKey = " + wgPrivateKey + "\nAddress = 10.0.0.2/32\n\n" +
		"[Peer]\nPublicKey = " + wgPublicKey + "\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 10.1.0.0/16\n\n" +
		"[Peer]\nPublicKey = " + wgPublicKey + "\nEndpoint = 198.51.100.9:2408\nAllowedIPs = 0.0.0.0/0\n"
	if _, err := ProxyMapFromLink(ini); err == nil {
		t.Error("two peers with one PublicKey: want an error")
	}
}

// A WireGuard outbound looks its flows' names up itself, so it carries the
// session's resolvers and asks them inside its tunnel: the pool's proxy, a
// route's target and the pinger's probe alike.
func TestWireGuardConfig_ResolvesNamesInsideTheTunnel(t *testing.T) {
	wg := "wireguard://" + url.QueryEscape(wgPrivateKey) + "@203.0.113.7:2408?publickey=" + url.QueryEscape(wgPublicKey) + "&address=172.16.0.2/32"
	wantResolvers := func(t *testing.T, p map[string]any, want []string) {
		t.Helper()
		if p["remote-dns-resolve"] != true || !reflect.DeepEqual(p["dns"], want) {
			t.Fatalf("remote-dns-resolve = %v, dns = %v, want true and %v", p["remote-dns-resolve"], p["dns"], want)
		}
	}
	servers := []string{"10.0.0.53", "tls://9.9.9.9"}
	for name, in := range map[string]Inbound{
		"tun":    {Tun: &TunInbound{DNS: dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: servers}}},
		"bridge": {Bridge: true, DNS: dnsconfig.Config{Mode: dnsconfig.ModeNormal, Servers: servers}},
	} {
		raw, _, err := buildRaw([]string{wg}, in, Options{}, routing.Profile{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		wantResolvers(t, raw.Proxy[0], servers)
	}

	// No resolver named: the default one, still inside the tunnel.
	raw, _, err := buildRaw([]string{wg}, Inbound{MixedPort: 17890}, Options{}, routing.Profile{})
	if err != nil {
		t.Fatal(err)
	}
	wantResolvers(t, raw.Proxy[0], []string{dnsconfig.DefaultResolver})

	prof := routing.Profile{
		Tiers:   []routing.Tier{{Routes: []routing.Route{{Match: []string{"domain:example.com"}, To: "wg"}}}},
		Targets: &routing.Targets{Version: 1, Servers: []routing.TargetServer{{ID: "wg", Link: wg}}},
	}
	raw, _, err = buildRaw([]string{namedLinkOne}, Inbound{Bridge: true, DNS: dnsconfig.Config{Servers: servers}}, Options{}, prof)
	if err != nil {
		t.Fatal(err)
	}
	wantResolvers(t, proxyNamed(t, raw.Proxy, serverNamePrefix+"wg"), servers)

	p, err := ProxyMapFromLink(wg)
	if err != nil {
		t.Fatal(err)
	}
	wantResolvers(t, p, []string{dnsconfig.DefaultResolver})
	if _, err := BuildConfig([]string{wg}, Inbound{Bridge: true, DNS: dnsconfig.Config{Servers: servers}}, Options{}, routing.Profile{}); err != nil {
		t.Fatalf("mihomo refuses the proxy: %v", err)
	}
}
