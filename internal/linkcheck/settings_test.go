//go:build !no_mihomo && !no_xray

package linkcheck

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Keep the inventory independent of the examples so removing a row fails.
const linkSettings = `
type encryption security path host headerType seed mtu tti serviceName mode authority extra fm
fp sni alpn ech pcs vcn cs pbk sid pqv spx flow packetEncoding allowInsecure insecure allow_insecure
ed eh support-x25519mlkem768 heartbeatPeriod x_padding_bytes peer mport ports hop-interval mportHopInt
minPacketSize maxPacketSize obfs obfs-password pinSHA256 up down upmbps downmbps plugin uot
congestion_control udp_relay_mode disable_sni publickey presharedkey reserved keepalive dns address
fragment noises scy aid add port id ps v net tls packetSize udpHop bbrProfile brutalUp brutalDown
udp-relay-mode servername key quicSecurity key/trojan quicSecurity/trojan
type/h2 authority/trojan authority/vmess authority/sni
fm/tcp fm/h3 fm/hy2 fm/tuic fm/wg fm/trojan fm/vmess fm/ss fm/ss-udp
pqv/tls pqv/trojan scheme/hysteria ech/hy2 vcn/hy2
`

func TestLinkSettingVerdicts(t *testing.T) {
	const id = "6f4b7a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b"
	const vless = "vless://" + id + "@server.example:443?"
	const tls = vless + "security=tls&"
	const ws = tls + "type=ws&"
	const grpc = tls + "type=grpc&sni=edge.example&"
	const kcp = vless + "type=kcp&"
	const pk = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
	const reality = "security=reality&fp=chrome&sni=edge.example&pbk=" + pk
	const hy = "hy2://fixture@server.example:443?"
	const tr = "trojan://fixture@server.example:443?"
	const vm = "vmess://" + id + "@server.example:443?"
	const ss = "ss://aes-256-gcm:fixture@server.example:443?"
	const tuic = "tuic://" + id + ":fixture@server.example:443?"
	const wg = "wireguard://AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE%3D@192.0.2.1:51820?publickey=" + pk + "%3D&address=10.0.0.2/32"
	pin := strings.Repeat("ab", 32)
	pqv := "&pqv=" + base64.RawURLEncoding.EncodeToString(make([]byte, 1952))
	udp := "&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"fixture"}}]}`)
	tcp := "&fm=" + url.QueryEscape(`{"tcp":[{"type":"header-custom","settings":{"clients":[[{"packet":[1,2,3]}]],"servers":[[{"packet":[4,5]}]]}}]}`)
	vmess := func(field string) string {
		body := `{"add":"server.example","port":443,"id":"` + id + `",` + field + `}`
		return "vmess://" + base64.StdEncoding.EncodeToString([]byte(body))
	}

	// These are the engines' verdicts. An accepted link can still lose a setting.
	rows := []struct {
		key          string
		xray, mihomo bool
		link         string
	}{
		{"type", false, true, tls + "type=http"},
		{"type/h2", false, true, tls + "type=h2"},
		{"encryption", true, true, vless + "encryption=none"},
		{"security", true, true, vless + "security=tls"},
		{"path", true, true, ws + "path=/stream"},
		{"host", true, true, ws + "host=edge.example"},
		{"headerType", true, true, vless + "type=raw&headerType=http"},
		{"seed", true, false, kcp + "seed=fixture"},
		{"mtu", true, false, kcp + "mtu=1350"},
		{"tti", true, false, kcp + "tti=50"},
		{"key", false, false, vless + "type=quic&key=fixture"},
		{"quicSecurity", false, false, vless + "type=quic&quicSecurity=aes-128-gcm"},
		{"key/trojan", false, false, tr + "type=quic&key=fixture"},
		{"quicSecurity/trojan", false, false, tr + "type=quic&quicSecurity=aes-128-gcm"},
		{"serviceName", true, true, grpc + "serviceName=svc"},
		{"mode", true, true, grpc + "mode=multi"},
		{"authority", true, false, grpc + "authority=other.example"},
		{"authority/sni", true, true, grpc + "authority=Edge.example:443"},
		{"authority/trojan", true, false, tr + "type=grpc&authority=other.example"},
		{"authority/vmess", true, false, vm + "type=grpc&authority=other.example"},
		{"extra", true, true, tls + "type=xhttp&extra=" + url.QueryEscape(`{"xPaddingBytes":"10-20"}`)},
		{"fm", true, true, tls + "fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"1-2"}}]}`)},
		{"fm/tcp", true, false, tls + tcp},
		{"fm/h3", true, true, tls + "type=xhttp&alpn=h3&fm=" + url.QueryEscape(`{"quicParams":{"congestion":"force-brutal","brutalUp":"60 mbps"}}`)},
		{"fm/hy2", true, true, hy + udp},
		{"fm/tuic", false, true, tuic + tcp},
		{"fm/wg", false, false, wg + udp},
		{"fm/trojan", true, true, tr + udp},
		{"fm/vmess", true, false, vm + tcp},
		{"fm/ss", true, false, ss + tcp},
		{"fm/ss-udp", true, false, ss + udp},
		{"fp", true, true, tls + "fp=chrome"},
		{"sni", true, true, tls + "sni=edge.example"},
		{"servername", true, true, vless + reality + "&servername=edge.example"},
		{"alpn", true, true, tls + "alpn=h2"},
		{"ech", true, true, tls + "ech=AEX%2BDQBBAAAgACAdd%2BscUi0IYFsXnUIU7ko2Nd9%2BF8M26pAGZVpz%2FKrWPgAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA%3D"},
		{"pcs", true, true, tls + "pcs=" + pin},
		{"pcs", true, true, tls + "pcs=" + url.QueryEscape(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 32)))},
		{"vcn", true, true, tls + "vcn=edge.example"},
		{"cs", true, true, tls + "cs=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
		{"pbk", true, true, vless + reality},
		{"sid", true, true, vless + reality + "&sid=abcd"},
		{"pqv", true, false, vless + reality + pqv},
		{"pqv/tls", true, true, tls + pqv},
		{"pqv/trojan", true, false, tr + reality + pqv},
		{"spx", true, true, "trojan://fixture@server.example:443?" + reality + "&spx=/path"},
		{"flow", true, true, vless + reality + "&flow=xtls-rprx-vision"},
		{"packetEncoding", true, true, vless + "packetEncoding=xudp"},
		{"allowInsecure", false, true, tls + "allowInsecure=1"},
		{"insecure", false, true, tls + "insecure=1"},
		{"allow_insecure", false, true, tls + "allow_insecure=1"},
		{"insecure", false, true, hy + "insecure=1"},
		{"insecure", true, true, hy + "insecure=1&pinSHA256=" + pin},
		{"ed", true, true, ws + "ed=2048"},
		{"eh", true, true, ws + "eh=Sec-WebSocket-Protocol"},
		{"support-x25519mlkem768", true, true, vless + reality + "&support-x25519mlkem768=true"},
		{"heartbeatPeriod", true, true, ws + "heartbeatPeriod=30"},
		{"x_padding_bytes", true, true, tls + "type=xhttp&x_padding_bytes=10-20"},
		{"peer", true, true, hy + "peer=edge.example"},
		{"mport", false, true, hy + "mport=20000-30000"},
		{"ports", false, true, hy + "ports=20000-30000"},
		{"hop-interval", true, true, hy + "hop-interval=30"},
		{"mportHopInt", true, true, hy + "mportHopInt=30"},
		{"minPacketSize", true, true, hy + "obfs=gecko&obfs-password=fixture&minPacketSize=512"},
		{"maxPacketSize", true, true, hy + "obfs=gecko&obfs-password=fixture&maxPacketSize=1200"},
		{"obfs", true, true, hy + "obfs=none"},
		{"obfs-password", true, true, hy + "obfs=salamander&obfs-password=fixture"},
		{"pinSHA256", true, true, hy + "pinSHA256=" + pin},
		{"pinSHA256", false, false, hy + "pinSHA256=---"},
		{"up", true, true, hy + "up=50"},
		{"down", true, true, hy + "down=100"},
		{"upmbps", true, true, hy + "upmbps=50"},
		{"downmbps", true, true, hy + "downmbps=100"},
		{"packetSize", true, true, hy + "obfs=salamander&obfs-password=fixture&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"fixture","packetSize":800}}]}`)},
		{"udpHop", false, true, hy + "fm=" + url.QueryEscape(`{"quicParams":{"udpHop":{"ports":"20000-30000","interval":30}}}`)},
		{"bbrProfile", true, true, hy + "fm=" + url.QueryEscape(`{"quicParams":{"bbrProfile":"aggressive"}}`)},
		{"brutalUp", true, true, hy + "fm=" + url.QueryEscape(`{"quicParams":{"brutalUp":"50 mbps"}}`)},
		{"brutalDown", true, true, hy + "fm=" + url.QueryEscape(`{"quicParams":{"brutalDown":"100 mbps"}}`)},
		{"scheme/hysteria", false, false, "hysteria://fixture@server.example:443?upmbps=10&downmbps=20"},
		{"ech", true, false, tls + "ech=https%3A%2F%2Fresolver.example%2Fdns-query"},
		{"ech/hy2", true, true, hy + "ech=AEX%2BDQBBAAAgACAdd%2BscUi0IYFsXnUIU7ko2Nd9%2BF8M26pAGZVpz%2FKrWPgAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA%3D"},
		{"ech/hy2", false, true, hy + "ech=1"},
		{"ech/hy2", true, true, hy + "ech=none"},
		{"ech/hy2", false, false, hy + "ech=AAAA"},
		{"ech/hy2", false, false, hy + "ech=AEX%2BDQBBFwAgACB%3D"},
		{"ech/hy2", true, false, hy + "ech=https%3A%2F%2Fresolver.example%2Fdns-query"},
		{"vcn/hy2", true, true, hy + "sni=edge.example&vcn=edge.example"},
		{"vcn/hy2", true, true, hy + "sni=edge.example&vcn=other.example,edge.example"},
		{"vcn/hy2", true, false, hy + "sni=edge.example&vcn=a.example,b.example"},
		{"pinSHA256", true, true, hy + "pinSHA256=" + url.QueryEscape(base64.StdEncoding.EncodeToString(make([]byte, 32)))},
		{"pinSHA256", true, false, hy + "pinSHA256=" + pin + "," + pin},
		{"obfs", false, false, hy + "obfs=other&obfs-password=fixture"},
		{"obfs", false, false, hy + "obfs=salamander"},
		{"fm/hy2", true, false, hy + "fm=" + url.QueryEscape(`{"udp":[{"type":"header-custom"}]}`)},
		{"plugin", false, true, ss + "plugin=obfs-local%3Bobfs%3Dhttp"},
		{"uot", true, true, ss + "uot=1"},
		{"congestion_control", false, true, tuic + "congestion_control=bbr"},
		{"udp_relay_mode", false, true, tuic + "udp_relay_mode=quic"},
		{"udp-relay-mode", false, true, tuic + "udp-relay-mode=quic"},
		{"disable_sni", false, true, tuic + "disable_sni=1"},
		{"publickey", false, true, wg},
		{"presharedkey", false, true, wg + "&presharedkey=" + pk + "%3D"},
		{"reserved", false, true, wg + "&reserved=1,2,3"},
		{"keepalive", false, true, wg + "&keepalive=25"},
		{"dns", false, true, wg + "&dns=192.0.2.2"},
		{"address", false, true, wg},
		{"fragment", true, true, tls + "fragment=10-20,10-20,tlshello"},
		{"noises", true, true, tls + "noises=rand,10-20,1"},
		{"scy", true, true, vmess(`"scy":"auto"`)},
		{"aid", false, true, vmess(`"aid":4`)},
		{"add", true, true, vmess(`"net":"tcp"`)},
		{"port", true, true, vmess(`"net":"tcp"`)},
		{"id", true, true, vmess(`"net":"tcp"`)},
		{"ps", true, true, vmess(`"ps":"example"`)},
		{"v", true, true, vmess(`"v":"2"`)},
		{"net", false, true, vmess(`"net":"h2"`)},
		{"tls", true, true, vmess(`"tls":"tls"`)},
	}

	listed, seen := strings.Fields(linkSettings), map[string]bool{}
	for _, row := range rows {
		if !slices.Contains(listed, row.key) {
			t.Errorf("unlisted setting %q", row.key)
		}
		seen[row.key] = true
		t.Run(row.key, func(t *testing.T) {
			got := Check(Request{Links: []string{row.link}}).Results[0]
			if got.Xray.Carried != row.xray || got.Mihomo.Carried != row.mihomo {
				t.Errorf("carried: xray %t, mihomo %t, want %t, %t", got.Xray.Carried, got.Mihomo.Carried, row.xray, row.mihomo)
			}
		})
	}
	for _, key := range listed {
		if !seen[key] {
			t.Errorf("missing verdicts for %q", key)
		}
	}
}
