package xhttplink

import (
	"encoding/json"
	"errors"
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
		{`{"downloadSettings":{` + entry + `,"finalmask":{"udp":false}}}`, "invalid xhttp download settings"},
		{`{"downloadSettings":{"address":"download.example"},"DOWNLOADSETTINGS":{"port":443,"network":"xhttp"}}`, ""},
		{`{"downloadSettings":{"port":443,"network":"xhttp"},"downloadSettings":null}`, ""},
		{`{"downloadSettings":{` + entry + `,"xhttpSettings":{"downloadSettings":{"finalmask":{"udp":[{"type":"udphop","settings":{"remotePorts":"env:TEST_XHTTP"}}]}},"extra":null}}}`, ""},
	}
	for _, tt := range cases {
		t.Run(tt.input, func(t *testing.T) {
			raw, _, err := ParseExtra(url.QueryEscape(tt.input), nil)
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

func TestParseExtraChecksOriginalMask(t *testing.T) {
	const mask = `{ "udp": [], "tcp": "not-an-array" }`
	const extra = `{"downloadSettings":{"address":"download.example","port":443,"network":"xhttp","FinalMask" : ` + mask + ` }}`
	called := false
	_, _, err := ParseExtra(extra, func(raw []byte) error {
		called = true
		if strings.TrimSpace(string(raw)) != mask || !json.Valid(raw) {
			t.Errorf("mask = %q, want %s", raw, mask)
		}
		return errors.New("detail not suitable for a status event")
	})
	if !called || err == nil || err.Error() != "invalid xhttp download settings" {
		t.Fatalf("typed mask validation: called=%t, err=%v", called, err)
	}
}
