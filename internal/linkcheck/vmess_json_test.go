//go:build !no_xray && !no_mihomo

package linkcheck

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

// mihomo cannot ask the DNS server a link names for its ECH config list, and
// without ECH it would send the server's name in clear.
func TestCheckVMessECHLookupStaysOffMihomo(t *testing.T) {
	const id = "11111111-2222-4333-8444-555555555555"
	for _, ech := range []string{
		"https://1.1.1.1/dns-query", "a.example+https://1.1.1.1/dns-query", "udp://1.1.1.1", "h2c://1.1.1.1/dns-query",
		"HTTPS://1.1.1.1/dns-query", " https://1.1.1.1/dns-query ", "1.1.1.1", "a.example+1.1.1.1",
	} {
		quoted, _ := json.Marshal(ech)
		code := linkverdict.Invalid
		if strings.Contains(ech, "://") {
			code = linkverdict.Unsupported
		}
		for form, link := range map[string]string{
			"JSON": "vmess://" + base64.StdEncoding.EncodeToString([]byte(
				`{"add":"vm.example.com","port":443,"id":"`+id+`","net":"ws","tls":"tls","ech":`+string(quoted)+`}`)),
			"JSON list": "vmess://" + base64.StdEncoding.EncodeToString([]byte(
				`{"add":"vm.example.com","port":443,"id":"`+id+`","net":"ws","tls":"tls","ech":[`+string(quoted)+`]}`)),
			"URI": "vmess://" + id + "@vm.example.com:443?type=ws&security=tls&ech=" + url.QueryEscape(ech),
		} {
			got := Check(Request{Links: []string{link}}).Results[0].Mihomo
			if got.Carried || got.Code != code || strings.Contains(got.Detail, "1.1.1.1") {
				t.Errorf("%s %q on mihomo: %+v", form, ech, got)
			}
		}
	}
}

func TestCheckVMessSharedJSON(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		fields       string
		xray, mihomo bool
		code, detail string // xray's
	}{
		{`"net":"ws","tls":"tls","ech":false`, true, true, "", ""},
		{`"net":"ws","tls":"tls","ech":true`, false, true, linkverdict.Unsupported, "ECH"},
		{`"net":"ws","tls":"tls","ech":"https://1.1.1.1/dns-query"`, true, false, "", ""},
		{`"net":"ws","tls":"tls","ech":"a.example+HTTPS://1.1.1.1/dns-query"`, true, false, "", ""},
		{`"net":"tcp","sid":[],"pbk":[],"fm":false`, true, true, "", ""},
		{`"net":"xhttp","type":"xhttp","mode":"auto","extra":[]`, true, false, "", ""},
		{`"net":"xhttp","type":"none","headers":"","xmux":""`, true, false, "", ""},
		{`"net":"tcp","tls":"tls","allowInsecure":1`, false, true, linkverdict.Unsafe, "pcs"},
		{`"net":"tcp","tls":"tls","allow_insecure":true`, false, true, linkverdict.Unsafe, "pcs"},
		{`"net":"tcp","tls":"tls","insecure":"1","allowInsecure":false`, false, true, linkverdict.Unsafe, "pcs"},
		{`"net":"tcp","tls":"tls","allowInsecure":1,"pcs":"` + pin + `"`, true, true, "", ""},
		{`"net":"xhttp","tls":"tls","allowInsecure":1`, true, false, "", "the certificate is checked"},
		{`"net":"xhttp","tls":"tls","allowInsecure":1,"pcs":"` + pin + `"`, true, false, "", ""},
		{`"net":"xhttp","allowInsecure":1`, true, false, "", ""},
	} {
		link := "vmess://" + base64.StdEncoding.EncodeToString([]byte(
			`{"add":"vm.example.com","port":443,"id":"11111111-2222-4333-8444-555555555555",`+tc.fields+`}`))
		got := Check(Request{Links: []string{link}}).Results[0]
		if got.Xray.Carried != tc.xray || got.Mihomo.Carried != tc.mihomo || got.Xray.Code != tc.code ||
			!strings.Contains(got.Xray.Detail, tc.detail) || tc.detail == "" && got.Xray.Detail != "" {
			t.Errorf("%s: %+v", tc.fields, got)
		}
	}
}
