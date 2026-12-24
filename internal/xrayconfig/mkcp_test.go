//go:build !no_xray

package xrayconfig

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net/url"
	"strings"
	"testing"

	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/kcp"
)

const testVMessLink = "vmess://" + testVMessUUID + "@127.0.0.1:443?"

func streamOf(t *testing.T, link string) (stream *internet.StreamConfig, masks string) {
	t.Helper()
	ob := buildLink(t, link).Config.OutboundConfigs[0]
	raw, _ := json.Marshal(ob.StreamSetting.FinalMask)
	built, err := ob.StreamSetting.Build()
	if err != nil {
		t.Fatal(err)
	}
	return built, string(raw)
}

func TestMKCP_MasksOfALink(t *testing.T) {
	const (
		original = `{"type":"mkcp-legacy","settings":{"header":"","value":""}}`
		seed     = `{"type":"mkcp-legacy","settings":{"header":"","value":"a b"}}`
		wechat   = `{"type":"mkcp-legacy","settings":{"header":"wechat","value":""}}`
	)
	salamander := `{"type":"salamander","settings":{"password":"fixture"}}`
	fm := func(udp string) string {
		return "&fm=" + url.QueryEscape(`{"tcp":[{"type":"sudoku"}],"udp":[`+udp+`]}`)
	}
	for query, want := range map[string]string{
		"":                                     original,
		"&headerType=none&mtu=1350":            original,
		"&seed=a%20b":                          seed,
		"&headerType=wechat-video&seed=a%20b":  seed + "," + wechat,
		"&headerType=WeChat&mtu=1350&tti=20":   original + "," + wechat,
		"&headerType=dns&host=fixture.example": original + `,{"type":"mkcp-legacy","settings":{"header":"dns","value":"fixture.example"}}`,
		"&headerType=srtp&host=other.example":  original + `,{"type":"mkcp-legacy","settings":{"header":"srtp","value":""}}`,
		// Whoever writes the packet size names every mask.
		"&mtu=1350&tti=20": "",
		"&tti=20" + fm(""): "",
		"&headerType=none&seed=a%20b" + fm(salamander):   salamander,
		"&headerType=wechat-video&mtu=1350" + fm(wechat): wechat,
	} {
		for _, link := range []string{testLocalVLESS, testTrojanLink, testVMessLink} {
			link += "type=kcp" + query
			stream, masks := streamOf(t, link)
			var got struct{ TCP, UDP []json.RawMessage }
			_ = json.Unmarshal([]byte(masks), &got)
			list := make([]string, len(got.UDP))
			for i, mask := range got.UDP {
				list[i] = string(mask)
			}
			if joined := strings.Join(list, ","); joined != want || len(got.TCP) != 0 {
				t.Errorf("%s: masks %s, want %s", query, masks, want)
			}
			if stream.ProtocolName != kcp.ProtocolName {
				t.Errorf("%s runs over %s", query, stream.ProtocolName)
			}
		}
	}
}

func TestMKCP_RefusesWhatNoServerAnswers(t *testing.T) {
	for _, query := range []string{"&headerType=http", "&headerType=dns&host=" + strings.Repeat("a", 64), "&security=reality&sni=a.test&pbk=" + strings.Repeat("A", 43)} {
		if carried, err := CheckLink(testLocalVLESS+"type=kcp"+query, ""); err == nil {
			t.Errorf("%s is carried: %t", query, carried)
		}
	}
	if _, err := CheckLink(testVLESSLink+"type=kcp&seed=fixture", ""); err == nil {
		t.Error("VLESS in the clear to a public server is carried")
	}
}

func TestMKCP_ReadsTheJSONForm(t *testing.T) {
	for name, tc := range map[string]struct {
		fields, masks string
		mtu           uint32
	}{
		"the usual":           {`"type":"none"`, `"value":""`, 1350},
		"a panel's sizes":     {`"type":"none","mtu":1200,"tti":20`, "", 1200},
		"a header and a seed": {`"type":"wechat-video","path":"fixture","mtu":"1200"`, `"header":"wechat"`, 1200},
		"a name asked for":    {`"type":"dns","host":"fixture.example"`, `"value":"fixture.example"`, 1350},
		"no UDP mask in fm":   {`"type":"none","mtu":1200,"tti":20,"fm":{"tcp":[{"type":"sudoku"}],"quicParams":{"congestion":"bbr"}}`, "", 1200},
		"sizes of no use":     {`"type":"none","mtu":{},"tti":[]`, `"value":""`, 1350},
	} {
		body := `{"add":"127.0.0.1","port":443,"id":"` + testVMessUUID + `","net":"kcp",` + tc.fields + `}`
		stream, masks := streamOf(t, "vmess://"+base64.StdEncoding.EncodeToString([]byte(body)))
		if !strings.Contains(masks, tc.masks) || tc.masks == "" && len(stream.Udpmasks) != 0 {
			t.Errorf("%s: masks %s, want %s", name, masks, tc.masks)
		}
		if mtu := kcpSettings(t, stream).Mtu; mtu != tc.mtu {
			t.Errorf("%s: MTU %d, want %d", name, mtu, tc.mtu)
		}
	}
}

func kcpSettings(t *testing.T, stream *internet.StreamConfig) *kcp.Config {
	t.Helper()
	settings, err := stream.GetEffectiveTransportSettings()
	if err != nil {
		t.Fatal(err)
	}
	return settings.(*kcp.Config)
}

// The pace is the client's own: no number costs the server, and none is
// followed to where it costs the device.
func TestMKCP_PaceStaysWithinBounds(t *testing.T) {
	const most = 4096 // packets of 8 KiB held for one connection each way
	for _, query := range []string{
		"", "&mtu=1", "&mtu=8192", "&mtu=4294967296", "&mtu=-1", "&mtu=x", "&tti=1", "&tti=1000", "&tti=x", "&mtu=21&tti=1000",
		"&mtu=1&tti=5000",
	} {
		link := testLocalVLESS + "type=kcp&headerType=none" + query
		if _, err := CheckLink(link, ""); err != nil {
			t.Errorf("%s: %v", query, err)
		}
		stream, _ := streamOf(t, link)
		c := kcpSettings(t, stream)
		if c.Mtu < 576 || c.Mtu > 1452 || c.Tti < 10 || c.Tti > 100 {
			t.Errorf("%s: MTU %d, TTI %d", query, c.Mtu, c.Tti)
		}
		if up, down, buffer := c.GetSendingInFlightSize(), c.GetReceivingInFlightSize(), c.GetSendingBufferSize(); up > most || down > most || buffer > 512 || buffer < up/2 {
			t.Errorf("%s: windows of %d and %d packets, a buffer of %d", query, up, down, buffer)
		}
	}
	stream, _ := streamOf(t, testLocalVLESS+"type=kcp&mtu=1200&tti=20")
	if c := kcpSettings(t, stream); c.Mtu != 1200 || c.Tti != 20 {
		t.Errorf("lost the link's pace: %v", c)
	}
	most32 := uint32(math.MaxUint32)
	pace := &xrayConf.KCPConfig{Mtu: &most32, Tti: &most32, UpCap: &most32, DownCap: &most32, CwndMultiplier: &most32, MaxSendingWindow: &most32}
	boundKCPPace(pace, nil)
	built, err := pace.Build()
	if err != nil {
		t.Fatal(err)
	}
	if c := built.(*kcp.Config); c.GetSendingInFlightSize() > most || c.GetReceivingInFlightSize() > most || c.GetSendingBufferSize() > 512 || c.CwndMultiplier > 512 {
		t.Errorf("a stream of its own numbers holds %v", c)
	}
}

// A full packet with its masks leaves in one piece.
func TestMKCP_PacketFitsWithItsMasks(t *testing.T) {
	custom := "&fm=" + url.QueryEscape(`{"udp":[{"type":"header-custom","settings":{"client":[{"rand":100}],"server":[{"rand":100}]}},{"type":"mkcp-legacy","settings":{"value":"s"}}]}`)
	for query, want := range map[string]uint32{
		"&headerType=none":                          1350,
		"&mtu=8000":                                 1452,
		"&mtu=8000&headerType=none":                 1452 - 6,
		"&mtu=8000&seed=x":                          1452 - 28,
		"&mtu=1460&seed=x&headerType=wechat-video":  1452 - 28 - 13,
		"&mtu=1460&seed=x&headerType=dns&host=a.io": 1452 - 28 - 22,
		"&mtu=1460" + custom:                        1452 - 100 - 28,
	} {
		stream, masks := streamOf(t, testLocalVLESS+"type=kcp"+query)
		if mtu := kcpSettings(t, stream).Mtu; mtu != want {
			t.Errorf("%s: MTU %d, want %d, under %s", query, mtu, want, masks)
		}
	}
}

func TestMKCP_UnderShadowsocks(t *testing.T) {
	stream := buildLink(t, "ss://aes-256-gcm:fixture@192.0.2.1:443?type=kcp&seed=s").Config.OutboundConfigs[0].StreamSetting
	if stream.KCPSettings == nil || len(stream.FinalMask.Udp) != 1 {
		t.Errorf("stream %+v", stream)
	}
}
