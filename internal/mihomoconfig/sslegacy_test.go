package mihomoconfig

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSSProxy_LegacyBase64HostPort(t *testing.T) {
	cases := []struct{ name, plain, host string }{
		{"IPv6", "aes-256-gcm:pass@[2001:db8::1]:8388", "2001:db8::1"},
		{"IPv4", "aes-256-gcm:pass@192.0.2.7:8388", "192.0.2.7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := ssProxy("ss://"+base64.StdEncoding.EncodeToString([]byte(c.plain)), "n")
			if err != nil {
				t.Fatal(err)
			}
			if p["server"] != c.host || p["port"] != 8388 {
				t.Fatalf("server/port = %v/%v", p["server"], p["port"])
			}
		})
	}
}

// Without its transport such a server never answers.
func TestSSProxy_RefusesATransport(t *testing.T) {
	const server = "ss://aes-256-gcm:fixture-secret@192.0.2.7:8388/?"
	for _, query := range []string{"type=ws&path=/s", "type=kcp&seed=s", "type=tcp&security=tls", "security=reality", "headerType=http", "type=ws&plugin=v2ray-plugin"} {
		if p, err := ssProxy(server+query, "n"); err == nil || strings.Contains(err.Error(), "fixture-secret") {
			t.Errorf("%s: %v, %v", query, p["type"], err)
		}
	}
	for _, query := range []string{"", "type=tcp", "type=RAW&security=none&headerType=none", "outline=1", "plugin=", "v2ray-plugin=", "gost="} {
		if _, err := ssProxy(server+query, "n"); err != nil {
			t.Errorf("%s: %v", query, err)
		}
	}
}
