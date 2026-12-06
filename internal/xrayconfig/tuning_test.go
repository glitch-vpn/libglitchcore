//go:build !no_xray

package xrayconfig

import (
	"testing"

	"github.com/xtls/xray-core/proxy/vless"
)

func TestApplyMuxBuildsNativeMultiplex(t *testing.T) {
	for _, tt := range []struct {
		name, link                 string
		tcp, udp, wantTCP, wantUDP int32
	}{
		{"vless", "vless://" + testVMessUUID + "@127.0.0.1:8443", 8, 4, 8, 4},
		{"vision", "vless://" + testVMessUUID + "@127.0.0.1:8443?security=tls&flow=xtls-rprx-vision", 8, 4, 0, 4},
		{"vmess", vmessShared(t, map[string]any{}), -1, 4, 0, 4},
		{"master switch off", "vless://" + testVMessUUID + "@127.0.0.1:8443", 0, 4, 0, 0},
		{"both pools off", "vless://" + testVMessUUID + "@127.0.0.1:8443", -1, -1, 0, 0},
		{"unsupported protocol", "ss://aes-128-gcm:test-password@127.0.0.1:8443", 8, 4, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := buildLink(t, tt.link)
			if err := ApplyMux(res.Config, res.OutboundTags, res.VisionTags, int(tt.tcp), int(tt.udp)); err != nil {
				t.Fatal(err)
			}
			built, err := res.Config.OutboundConfigs[0].Build()
			if err != nil {
				t.Fatal(err)
			}
			settings, err := built.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			var mux *vless.Multiplex
			if c, ok := settings.(interface{ GetMultiplex() *vless.Multiplex }); ok {
				mux = c.GetMultiplex()
			}
			if mux.GetConcurrency() != tt.wantTCP || mux.GetXudpConcurrency() != tt.wantUDP {
				t.Fatalf("multiplex = %v, want TCP %d UDP %d", mux, tt.wantTCP, tt.wantUDP)
			}
		})
	}
}
