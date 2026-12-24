package mihomoconfig

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

// Cloudflare's, as its HTTPS records publish it.
const testECHList = "AEX+DQBBAAAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA="

func TestHysteriaSettings(t *testing.T) {
	const hy = "hy2://fixture@server.example:443?"
	const mask = `{"udp":[{"type":"salamander","settings":{"password":"fixture","packetSize":"600-1100"}},
		{"type":"udphop","settings":{"mode":"intervallocal,intervalremote","interval":"10-20","remotePorts":"5000-6000"}}],
		"quicParams":{"brutalUp":"50 mbps","brutalDown":200,"congestion":"brutal"}}`
	fm := "fm=" + url.QueryEscape(mask)
	for _, tc := range []struct {
		name, link string
		want       map[string]any
	}{
		{"inactive TCP", hy + `fm={"tcp":"unused"}`, nil},
		{"first mask", hy + "fm=%20&fm=unused", nil},
		{"legacy", hy + "fragment=10-20,10-20,tlshello&noises=rand,10-20,1", nil},
		{"mask only", hy + `fm={"udp":[{"type":"salamander","settings":{"password":"fixture","packetSize":"0-0"}}]}`, map[string]any{"obfs": "salamander", "obfs-password": "fixture"}},
		{"ECH list unescaped", hy + "vcn=verify.example&ech=" + testECHList, map[string]any{
			"name-cert-verify": "verify.example", "ech-opts": map[string]any{"enable": true, "config": testECHList},
		}},
		{"names", hy + "sni=b.example&vcn=a.example,b.example", map[string]any{"name-cert-verify": "b.example"}},
		{"names without sni", hy + "vcn=a.example,server.example", map[string]any{"name-cert-verify": "server.example"}},
		{"bbr with a rate", hy + "fm=" + url.QueryEscape(`{"quicParams":{"congestion":"bbr","brutalUp":"50 mbps","brutalDown":"60 mbps"}}`), map[string]any{
			"up": nil, "down": "60000000 bps",
		}},
		{"reno with a rate", hy + "congestion=reno&up=50", map[string]any{"up": nil}},
		{"unreadable tuning", hy + "mport=1,65536&hop-interval=private&bbr-profile=private&up=private&congestion=cubic", map[string]any{
			"port": 443, "ports": nil, "hop-interval": nil, "bbr-profile": nil, "up": nil,
		}},
		{"masks", hy + "obfs=salamander&obfs-password=fixture&" + fm, map[string]any{
			"obfs": "gecko", "obfs-password": "fixture", "obfs-min-packet-size": 600, "obfs-max-packet-size": 1100,
			"ports": "5000-6000", "hop-interval": "10-20", "up": "50000000 bps", "down": nil,
		}},
		{"authority", "HY2://fixture@[::1]:8443,9000-9010?mport=1&ports=2&" + fm, map[string]any{
			"server": "::1", "port": 8443, "ports": "8443,9000-9010",
		}},
		{"query", hy + "mport=8000-8010&ports=2&mportHopInt=15&upmbps=7&downmbps=8&" + fm, map[string]any{
			"port": 443, "ports": "8000-8010", "hop-interval": "15-15", "up": "7000000 bps", "down": "8000000 bps",
		}},
		{"quic", hy + "fm=" + url.QueryEscape(`{"quicParams":{"udpHop":{"ports":"4500-4600","interval":10},"bbrProfile":"aggressive"}}`), map[string]any{
			"ports": "4500-4600", "hop-interval": "10-10", "bbr-profile": "aggressive",
		}},
		{"flat", hy + "obfs=gecko&obfs-password=fixture&minPacketSize=520&maxPacketSize=1100&peer=edge.example&vcn=other.example&ech=" + testECHList + "&allowInsecure=1&ports=8000-8010", map[string]any{
			"obfs-min-packet-size": 520, "obfs-max-packet-size": 1100, "sni": "edge.example", "name-cert-verify": "other.example",
			"ech-opts": map[string]any{"enable": true, "config": testECHList}, "skip-cert-verify": true, "ports": "8000-8010",
		}},
		{"windows", hy + "fm=" + url.QueryEscape(`{"quicParams":{"initStreamReceiveWindow":65536,"maxConnectionReceiveWindow":131072,"unknown":1}}`), map[string]any{
			"initial-stream-receive-window": uint64(65536), "max-connection-receive-window": uint64(131072),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ProxyMapFromLink(tc.link)
			if err != nil {
				t.Fatal(err)
			}
			for k, want := range tc.want {
				if !reflect.DeepEqual(p[k], want) {
					t.Errorf("incorrect %s", k)
				}
			}
		})
	}
}

func TestHysteriaRefusals(t *testing.T) {
	const hy = "hy2://private@server.example:443?"
	for i, link := range []string{
		hy + "vcn=a,b", hy + "pinSHA256=a,b",
		hy + "ech=1", hy + "ech=AAAA", hy + "ech=private",
		hy + "ech=https%3A%2F%2Fresolver.example%2Fdns-query", hy + "ech=private.example%2Bhttps%3A%2F%2Fresolver.example%2Fdns-query",
		hy + "fm=" + url.QueryEscape(`{"udp":[{"type":"noise"},{"type":"header-custom"}]}`),
		hy + "fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"a"}},{"type":"salamander","settings":{"password":"a"}}]}`),
		hy + "fm=" + url.QueryEscape(`{"udp":[{"type":"salamander"}]}`),
		hy + "obfs=private&obfs-password=fixture", hy + "obfs=salamander",
	} {
		if _, err := ProxyMapFromLink(link); err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("case %d: expected a safe refusal", i)
		}
	}
}

func TestHysteriaNoObfs(t *testing.T) {
	p, err := ProxyMapFromLink("hy2://fixture@host?obfs=none&obfs-password=unused")
	if err != nil || p["obfs"] != nil || p["obfs-password"] != nil {
		t.Error("obfs=none should disable obfuscation")
	}
}

func TestHysteriaVersion1IsRefusedByName(t *testing.T) {
	_, err := ProxyMapFromLink("hysteria://private@server.example:443?upmbps=10&downmbps=50")
	if err == nil || linkverdict.From(false, err) != (linkverdict.Verdict{Code: linkverdict.Protocol, Detail: "Hysteria version 1 is not supported"}) {
		t.Errorf("got %v", err)
	}
}
