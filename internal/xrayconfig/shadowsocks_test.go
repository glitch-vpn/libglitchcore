//go:build !no_xray

package xrayconfig

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestShadowsocks_CarriesItsStream(t *testing.T) {
	tcpMask := `{"type":"sudoku","settings":{"password":"p"}}`
	udpMask := `{"type":"salamander","settings":{"password":"fixture"}}`
	fm := url.QueryEscape(`{"tcp":[` + tcpMask + `],"udp":[{"type":"noise","settings":{"noise":[{"rand":"1-2"}]}},` + udpMask + `],"quicParams":{"congestion":"bbr"}}`)
	userInfo := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:fixture"))
	whole := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:fixture@192.0.2.1:443"))
	for _, server := range []string{
		"ss://" + userInfo + "@192.0.2.1:443", "ss://" + userInfo + "@192.0.2.1:443/", "ss://" + whole,
		"ss://2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg%3D%3D@192.0.2.1:443",
	} {
		stream := buildLink(t, server+"?type=ws&path=%2Fs%3Bx&host=h.test&security=tls&sni=s.test&fp=firefox#n").Config.OutboundConfigs[0].StreamSetting
		if stream.WSSettings == nil || stream.WSSettings.Path != "/s;x" || stream.TLSSettings == nil || stream.TLSSettings.ServerName != "s.test" {
			t.Fatalf("%s lost its stream", server)
		}
		// Its own datagrams go beside the stream, under the masks for UDP.
		mask := buildLink(t, server+"?type=tcp&fm="+fm).Config.OutboundConfigs[0].StreamSetting.FinalMask
		if raw, _ := json.Marshal(mask); string(raw) != `{"tcp":[`+tcpMask+`],"udp":[`+udpMask+`],"quicParams":null}` {
			t.Errorf("%s: masks %s", server, raw)
		}
	}
}

func TestShadowsocks_PlainLinkKeepsItsOutbound(t *testing.T) {
	const server = "ss://aes-256-gcm:fixture@192.0.2.1:443"
	want, _ := json.Marshal(buildLink(t, server).Config.OutboundConfigs)
	for _, query := range []string{"/?outline=1", "?type=tcp", "?type=raw&security=none&headerType=none", "?plugin=", "?v2ray-plugin=&shadow-tls=", "?uot=1&tfo=1", "?group=x&udp=1"} {
		if got, _ := json.Marshal(buildLink(t, server+query).Config.OutboundConfigs); string(got) != string(want) {
			t.Errorf("%s: %s, want %s", query, got, want)
		}
	}
}

func TestShadowsocks_NamesGost(t *testing.T) {
	for _, link := range []string{
		"ss://aes-256-gcm:pw@192.0.2.1:443?plugin=gost-plugin%3Bmode%3Dwebsocket",
		"ss://aes-256-gcm:pw@192.0.2.1:443?gost=",
		storedXray(`{"protocol":"shadowsocks","settings":{"address":"192.0.2.1","port":443,"method":"aes-256-gcm","password":"pw","plugin":"gost-plugin"}}`),
	} {
		if _, err := BuildConfigResolvingAtDial(link); err == nil || !strings.Contains(err.Error(), "gost") {
			t.Errorf("%s: %v", link, err)
		}
	}
}

func TestShadowsocks_RefusesWhatXrayCannotRun(t *testing.T) {
	const server = "ss://aes-256-gcm:fixture-secret@192.0.2.1:443?"
	for query, another := range map[string]bool{
		"plugin=obfs-local%3Bobfs%3Dhttp":   true,
		"type=ws&plugin=v2ray-plugin%3Btls": true,
		"shadow-tls=e30":                    true,
		"type=h2":                           true,
		"type=meek":                         true,
		"security=xtls":                     false,
		"security=tls&allowInsecure=1":      false,
		"fm=%7B%22udp%22%3A%5B%7B%22type%22%3A%22realm%22%7D%5D%7D": false,
	} {
		_, err := BuildConfigResolvingAtDial(server + query)
		if err == nil || strings.Contains(err.Error(), "fixture-secret") {
			t.Errorf("%s: %v", query, err)
		} else if lacks := errors.As(err, new(NotCarriedError)); lacks != another {
			t.Errorf("%s: another engine may carry it: %t, want %t", query, lacks, another)
		}
	}
}
