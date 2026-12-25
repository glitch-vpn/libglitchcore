//go:build !no_mihomo

package mihomoconfig

import (
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

func TestSSPlugins(t *testing.T) {
	const base = "ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:443/?plugin="
	for _, tt := range []struct {
		arg, plugin, mode, host, path string
		tls, mux                      bool
	}{
		{"obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dfront.test", "obfs", "http", "front.test", "", false, false},
		{"simple-obfs;obfs=tls;obfs-host=front.test", "obfs", "tls", "front.test", "", false, false},
		{"obfs;obfs%3Dhttp%3Bobfs-host%3Dfront.test", "obfs", "http", "front.test", "", false, false},
		{"obfs-local;obfs=http;path=/", "obfs", "http", "", "", false, false},
		{"obfs-local;obfs-uri=/;obfs=http", "obfs", "http", "", "", false, false},
		{"v2ray-plugin;fast-open;tls", "v2ray-plugin", "websocket", "cloudfront.com", "/", true, true},
		{"v2ray-plugin;tls", "v2ray-plugin", "websocket", "cloudfront.com", "/", true, true},
		{"v2ray-plugin;mode=websocket;host=edge.test;path=%2Fa%5C%3Bb%3Fx%5C%3D1%5C%2C2;tls;mux=0;", "v2ray-plugin", "websocket", "edge.test", "/a;b?x=1,2", true, false},
		{"v2ray-plugin;obfs=websocket;obfs-host=edge.test;path=/;tls=false;mux=8", "v2ray-plugin", "websocket", "edge.test", "/", false, true},
		{"gost;mode=websocket;host=edge.test;path=/ws;tls=false;mux=true", "gost-plugin", "websocket", "edge.test", "/ws", false, true},
		{"shadow-tls;host=edge.test;password=pw;version=3", "shadow-tls", "", "edge.test", "", false, false},
	} {
		p, err := ProxyMapFromLink(base + tt.arg + "#node")
		if err != nil {
			t.Error(tt.plugin, err)
			continue
		}
		opts := object(p["plugin-opts"])
		if p["plugin"] != tt.plugin || textOption(opts["mode"]) != tt.mode || textOption(opts["path"]) != tt.path || textOption(opts["host"]) != tt.host || (opts["tls"] == true) != tt.tls || (opts["mux"] == true) != tt.mux {
			t.Errorf("wrong %s options", tt.plugin)
		}
	}
	for _, tt := range [][2]string{
		{"obfs-local;obfs=http;path=/other", "path"}, {"obfs;obfs=tls;path=/", "path"}, {"gost-plugin", "gost-plugin"},
		{"kcptun", "kcptun"}, {"v2ray-plugin;mode=quic", "mode"}, {"v2ray-plugin;mux=bad", "mux"}, {"obfs-local;obfs=bad", "obfs"},
		{"v2ray-plugin;certRaw=SECRET", "certRaw"}, {"v2ray-plugin;tls;key=SECRET", "key"}, {"shadow-tls;host=edge.test;password=SECRET;version=9", "version"},
		{"gost;path=/;unsupported-flag=SECRET", "unsupported-flag"}, {"obfs-local;obfs=http;obfs=tls", "obfs"},
	} {
		_, err := CheckLink(base+tt[0], "")
		v := linkverdict.From(false, err)
		if v.Code != linkverdict.Unsupported || !strings.Contains(v.Detail, tt[1]) || strings.Contains(v.Detail, "SECRET") || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("expected safe refusal naming %s", tt[1])
		}
	}
}
