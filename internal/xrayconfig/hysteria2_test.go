//go:build !no_xray

package xrayconfig

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

const testHysteria2 = "hy2://user:p%40ss@server.example:8443?sni=edge.example&"

func hysteria2Outbound(t *testing.T, query string) *xrayConf.OutboundDetourConfig {
	t.Helper()
	ob, host, err := outboundFromLink(testHysteria2+query, OutboundTag, keepHost)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	if host != "server.example" {
		t.Errorf("host = %q", host)
	}
	if err := checkOutbound(*ob, nil, ""); err != nil {
		t.Errorf("%s: %v", query, err)
	}
	return ob
}

func TestHysteria2Outbound(t *testing.T) {
	const list = "AEX+DQBBAAAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA="
	ob := hysteria2Outbound(t, "vcn=a.example,b.example&ech="+list)
	stream := ob.StreamSetting
	if string(*ob.Settings) != `{"version":2,"address":"server.example","port":8443}` || stream.HysteriaSettings.Auth != "user:p@ss" {
		t.Errorf("server = %s, auth %q", *ob.Settings, stream.HysteriaSettings.Auth)
	}
	tls := stream.TLSSettings
	if tls.ServerName != "edge.example" || tls.VerifyPeerCertByName != "a.example,b.example" || tls.ECHConfigList != list {
		t.Errorf("tls = %+v", tls)
	}
	if quic := stream.FinalMask.QuicParams; quic.KeepAlivePeriod != 10 {
		t.Errorf("a connection with nothing to say ends: %+v", quic)
	}
}

func TestHysteria2QUICSettings(t *testing.T) {
	q := hysteria2Outbound(t, "up=60&down=100").StreamSetting.FinalMask.QuicParams
	up, _ := q.BrutalUp.Bps()
	down, _ := q.BrutalDown.Bps()
	if up != 7500000 || down != 12500000 {
		t.Errorf("bytes per second: %d up, %d down", up, down)
	}

	for written, want := range map[string]xrayConf.QuicParamsConfig{
		`{"congestion":"BBR","bbrProfile":"aggressive","brutalUp":"100 mb","brutalDown":"1g"}`: {
			Congestion: "bbr", BbrProfile: "aggressive", BrutalUp: "100000000 bps", BrutalDown: "1000000000 bps", KeepAlivePeriod: 10,
		},
		`{"congestion":"cubic","brutalUp":"fast","maxIdleTimeout":3,"keepAlivePeriod":61,"initStreamReceiveWindow":1}`: {KeepAlivePeriod: 10},
		`{"congestion":"force-brutal","brutalUp":0,"debug":true,"maxIncomingStreams":3}`:                               {KeepAlivePeriod: 10},
		`{"brutalUp":60,"maxIdleTimeout":60,"keepAlivePeriod":20,"disableGSO":true,"maxStreamReceiveWindow":4611686018427387904}`: {
			MaxIdleTimeout: 60, KeepAlivePeriod: 20, DisableGSO: true, MaxStreamReceiveWindow: maxQUICWindow,
		},
	} {
		ob := hysteria2Outbound(t, "fm="+url.QueryEscape(`{"quicParams":`+written+`}`))
		if got := *ob.StreamSetting.FinalMask.QuicParams; got != want {
			t.Errorf("%s: %+v", written, got)
		}
	}
}

func TestHysteria2NoECH(t *testing.T) {
	if hysteria2Outbound(t, "ech=none").StreamSetting.TLSSettings.ECHConfigList != "" {
		t.Error("treated none as an ECH key")
	}
}

func TestHysteria2Masks(t *testing.T) {
	const salamander = `{"type":"salamander","settings":{"password":"fixture"}}`
	for name, c := range map[string]struct{ query, want string }{
		"none":         {"", `[]`},
		"flat":         {"obfs=salamander&obfs-password=fixture", `[` + salamander + `]`},
		"flat gecko":   {"obfs=gecko&obfs-password=fixture", `[{"type":"salamander","settings":{"packetSize":"512-1200","password":"fixture"}}]`},
		"split gecko":  {"obfs=salamander&obfs-password=fixture&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"packetSize":800}}]}`), `[{"type":"salamander","settings":{"packetSize":"800-800","password":"fixture"}}]`},
		"both":         {"obfs=salamander&obfs-password=fixture&fm=" + url.QueryEscape(`{"udp":[`+salamander+`]}`), `[` + salamander + `]`},
		"twice":        {"fm=" + url.QueryEscape(`{"udp":[`+salamander+`,`+salamander+`]}`), `[` + salamander + `,` + salamander + `]`},
		"client's hop": {"fm=" + url.QueryEscape(`{"tcp":[{"type":"sudoku"}],"udp":[{"type":"udphop","settings":{"mode":"intervalLocal"}}]}`), `[]`},
	} {
		udp := hysteria2Outbound(t, c.query).StreamSetting.FinalMask.Udp
		if udp == nil {
			udp = []xrayConf.Mask{}
		}
		if got, _ := json.Marshal(udp); string(got) != c.want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// Each is mihomo's to judge, so a dial on no engine in particular tries it.
func TestHysteria2LinksXrayLeaves(t *testing.T) {
	for query, code := range map[string]string{
		"fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"fixture-secret","unknown":1}}]}`): linkverdict.Invalid,
		"fm=" + url.QueryEscape(`{"udp":[{"type":"udphop","settings":{"remotePorts":"2000-3000"}}]}`):                   linkverdict.Unsupported,
		"mport=20000-50000":        linkverdict.Unsupported,
		"insecure=1":               linkverdict.Unsafe,
		"ech=1":                    linkverdict.Unsupported,
		"pinSHA256=fixture-secret": linkverdict.Invalid,
		"pinSHA256=---":            linkverdict.Invalid,
		"fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"fixture-secret","packetSize":3000}}]}`): linkverdict.Invalid,
		"fm=" + url.QueryEscape(`{"unknown":{}}`):                                                      linkverdict.Invalid,
		"fm=" + url.QueryEscape(`[{"type":"realm"}]`):                                                  linkverdict.Invalid,
		"fm=" + url.QueryEscape(`{"udp":[{"type":"realm","settings":{"password":"fixture-secret"}}]}`): linkverdict.Unsupported,
		"obfs=salamander&obfs-password=pw":                                                             linkverdict.Invalid,
	} {
		_, _, err := outboundFromLink(testHysteria2+query, OutboundTag, keepHost)
		var lacking NotCarriedError
		if !errors.As(err, &lacking) || linkverdict.From(false, err).Code != code || strings.Contains(err.Error(), "fixture-secret") {
			t.Errorf("%s: %v", query, err)
		}
	}
}
