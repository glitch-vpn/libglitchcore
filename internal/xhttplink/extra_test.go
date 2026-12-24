package xhttplink

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestParseExtraEndpoint(t *testing.T) {
	const entry = `"address":"download.example","port":443,"network":"splithttp"`
	cases := []struct{ input, reason string }{
		{`{"downloadSettings":[]}`, "invalid xhttp download settings"},
		{`{"downloadSettings":{` + entry + `,"port":"443"}}`, "invalid xhttp download settings"},
		{`{"downloadSettings":{` + entry + `,"port":-1}}`, "invalid xhttp download settings"},
		{`{"downloadSettings":{` + entry + `,"port":65536}}`, "invalid xhttp download settings"},
		{`{"downloadSettings":{` + entry + `,"port":443.0}}`, "invalid xhttp download settings"},
		{`{"downloadSettings":{` + entry + `,"network":"ſplithttp"}}`, "require an xhttp transport"},
		{`{"downloadSettings":{"address":"env:TEST_XHTTP"},"downloadSettings":{` + entry + `}}`, "address does not support environment references"},
		{`{"downloadSettings":{"port":443,"network":"xhttp"},"downloadSettİngs":{"address":"download.example"}}`, "require an address"},
		{`{"downloadSettings":{"address":"download.example"},"DOWNLOADSETTINGS":{"port":443,"network":"xhttp"}}`, ""},
		{`{"downloadSettings":{"port":443,"network":"xhttp"},"downloadSettings":null}`, ""},
	}
	for _, tt := range cases {
		t.Run(tt.input, func(t *testing.T) {
			raw, _, err := ParseExtra(url.Values{"extra": {url.QueryEscape(tt.input)}})
			if tt.reason == "" {
				if err != nil || string(raw) != tt.input {
					t.Fatalf("normalized extra = %q, err=%v", raw, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.reason) {
				t.Fatalf("err = %v, want %q", err, tt.reason)
			}
		})
	}
}

func TestParseExtraSession(t *testing.T) {
	const download = `{"downloadSettings":{"address":"d.example","port":443,"network":"xhttp","splithttpSettings":`
	for _, tt := range []struct{ name, extra, query, want string }{
		{"older names", `{"sessionPlacement":"query","sessionKey":"s","headers":{"sessionKey":"kept"}}`, "",
			`{"headers":{"sessionKey":"kept"},"sessionIDPlacement":"query","sessionIDKey":"s"}`},
		{"current names win", `{"SessionIDPlacement":"cookie","sessionPlacement":"query","sessionKey":"old","sessionIDKey":"new"}`, "",
			`{"SessionIDPlacement":"cookie","sessionIDKey":"new"}`},
		{"an empty current name does not", `{"sessionPlacement":"query","sessionIDPlacement":"","sessionIDKey":null,"sessionKey":"s"}`, "",
			`{"sessionIDPlacement":"query","sessionIDKey":"s"}`},
		{"the default", `{"sessionPlacement":"path","sessionKey":"s"}`, "", `{}`},
		{"no value an engine takes", `{"sessionPlacement":"nowhere","sessionKey":5}`, "", `{}`},
		{"repeated", `{"sessionPlacement":"query","sessionKey":"a","SESSIONKEY":"b"}`, "", `{"sessionIDPlacement":"query","sessionIDKey":"b"}`},
		{"download", download + `{"sessionPlacement":"query","sessionKey":"s"}}}`, "",
			download + `{"sessionIDPlacement":"query","sessionIDKey":"s"}}}`},
		{"download overridden by its extra", download + `{"sessionPlacement":"query","extra":{"sessionPlacement":"cookie"}}}}`, "",
			download + `{"extra":{"sessionIDPlacement":"cookie"}}}}`},
		{"table and length", "", "sit=number&sil=12", `{"sessionIDTable":"number","sessionIDLength":"12"}`},
		{"table and length in null", "null", "sit=number&sil=8-16", `{"sessionIDTable":"number","sessionIDLength":"8-16"}`},
		{"length beside a table", `{ "sessionIDTable":"number" }`, "sit=hex&sil=12", `{"sessionIDTable":"number","sessionIDLength":"12"}`},
		{"extra before query", `{"sit":"abcd","sil":16}`, "sit=hex&sil=12", `{"sessionIDTable":"abcd","sessionIDLength":16}`},
		{"table size", "", "sit=64&sil=12", ``},
		{"table size that reads as an alphabet", "", "sit=62&sil=36", ``},
		{"table size as a number", `{"sit":62,"sil":36}`, "", `{}`},
		{"too few", "", "sit=hex&sil=7", ``},
		{"just enough", "", "sit=hex&sil=8", `{"sessionIDTable":"hex","sessionIDLength":"8"}`},
		{"no table", "", "sil=12", ``},
		{"no length", "", "sit=36", ``},
		{"zeros", "", "sit=0&sil=0", ``},
		{"uuid", "", "sit=uuid&sil=36", ``},
		{"no number", "", "sit=hex&sil=many", ``},
		{"too long", "", "sit=hex&sil=8-1025", ``},
		{"other alphabet", "", "sit=абвг&sil=20", ``},
	} {
		t.Run(tt.name, func(t *testing.T) {
			q, _ := url.ParseQuery(tt.query)
			q.Set("extra", tt.extra)
			raw, fields, err := ParseExtra(q)
			if err != nil || string(raw) != tt.want {
				t.Fatalf("extra = %s, err = %v, want %s", raw, err, tt.want)
			}
			if decoded, err := json.Marshal(fields); tt.want != "" && (err != nil || string(decoded) != tt.want) {
				t.Fatalf("fields = %s, err = %v, want %s", decoded, err, tt.want)
			}
		})
	}
}
