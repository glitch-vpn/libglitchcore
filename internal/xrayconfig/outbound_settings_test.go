//go:build !no_xray

package xrayconfig

import (
	"encoding/json"
	"testing"
)

func TestShareLinksBuildFlatOutboundSettings(t *testing.T) {
	tests := []struct {
		protocol string
		link     string
		want     map[string]any
	}{
		{"vless", "vless://" + testVMessUUID + "@127.0.0.1:8443?security=tls&flow=xtls-rprx-vision", map[string]any{
			"id": testVMessUUID, "flow": "xtls-rprx-vision", "encryption": "none",
		}},
		{"vmess", vmessShared(t, map[string]any{"add": "127.0.0.1", "port": "8443", "scy": "aes-128-gcm"}), map[string]any{
			"id": testVMessUUID, "security": "aes-128-gcm",
		}},
		{"trojan", "trojan://test-password@127.0.0.1:8443", map[string]any{"password": "test-password"}},
		{"shadowsocks", "ss://aes-128-gcm:test-password@127.0.0.1:8443", map[string]any{
			"method": "aes-128-gcm", "password": "test-password",
		}},
		{"socks", "socks5://test-user:test-password@127.0.0.1:8443", map[string]any{
			"user": "test-user", "pass": "test-password",
		}},
		{"http", "http://test-user:test-password@127.0.0.1:8443", map[string]any{
			"user": "test-user", "pass": "test-password",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.protocol, func(t *testing.T) {
			ob := buildLink(t, tt.link).Config.OutboundConfigs[0]
			var fields map[string]any
			if err := json.Unmarshal(*ob.Settings, &fields); err != nil {
				t.Fatal(err)
			}
			tt.want["address"], tt.want["port"] = "127.0.0.1", float64(8443)
			for key, want := range tt.want {
				if got := fields[key]; got != want {
					t.Errorf("%s = %v, want %v", key, got, want)
				}
			}
		})
	}
}
