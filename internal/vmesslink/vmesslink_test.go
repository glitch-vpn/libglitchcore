package vmesslink

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const testUUID = "6f4b7a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b"

func sharedLink(t *testing.T, fields map[string]any) string {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(b)
}

func TestParse_SharedJSON(t *testing.T) {
	link := sharedLink(t, map[string]any{
		"v": "2", "ps": "🇩🇪 Frankfurt+1", "add": "vm.example.com", "port": "443", "id": testUUID,
		"aid": "0", "scy": "chacha20-poly1305", "net": "ws", "type": "none", "host": "cdn.example.com",
		"path": "/vm?ed=2048", "tls": "tls", "sni": "sni.example.com", "alpn": "h2,http/1.1",
		"fp": "chrome", "insecure": "1",
	})
	l, err := Parse(link)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if l.Name != "🇩🇪 Frankfurt+1" || l.Host != "vm.example.com" || l.Port != 443 || l.ID != testUUID ||
		l.AlterID != 0 || l.Cipher != "chacha20-poly1305" {
		t.Fatalf("link = %+v", l)
	}
	want := map[string]string{
		"type": "ws", "headerType": "none", "host": "cdn.example.com", "path": "/vm?ed=2048",
		"security": "tls", "sni": "sni.example.com", "alpn": "h2,http/1.1", "fp": "chrome", "insecure": "1",
	}
	for k, v := range want {
		if got := l.Params.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

// Older v2rayN versions write the numbers as JSON numbers.
func TestParse_SharedJSONNumbers(t *testing.T) {
	l, err := Parse(sharedLink(t, map[string]any{"v": 2, "add": "203.0.113.5", "port": 8080, "id": testUUID, "aid": 64}))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if l.Port != 8080 || l.AlterID != 64 || l.Cipher != "auto" || l.Params.Get("type") != "tcp" {
		t.Fatalf("link = %+v", l)
	}
}

func TestParse_SharedJSONNetworkFields(t *testing.T) {
	cases := []struct {
		name   string
		fields map[string]any
		want   map[string]string
	}{
		{
			name:   "http_is_h2",
			fields: map[string]any{"net": "http", "host": "a.example.com", "path": "/h2"},
			want:   map[string]string{"type": "h2", "host": "a.example.com", "path": "/h2"},
		},
		{
			name:   "tcp_http_header",
			fields: map[string]any{"net": "tcp", "type": "http", "host": "a.example.com", "path": "/"},
			want:   map[string]string{"type": "tcp", "headerType": "http", "host": "a.example.com"},
		},
		{
			name:   "grpc_path_is_service",
			fields: map[string]any{"net": "grpc", "type": "multi", "host": "auth.example.com", "path": "svc"},
			want:   map[string]string{"type": "grpc", "serviceName": "svc", "authority": "auth.example.com", "mode": "multi", "path": ""},
		},
		{
			name:   "kcp_path_is_seed",
			fields: map[string]any{"net": "kcp", "type": "wechat-video", "path": "seed"},
			want:   map[string]string{"type": "kcp", "seed": "seed", "headerType": "wechat-video"},
		},
		{
			name:   "raw_alias",
			fields: map[string]any{"net": "raw", "tls": "TLS"},
			want:   map[string]string{"type": "tcp", "security": "tls"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.fields["add"], tc.fields["port"], tc.fields["id"] = "203.0.113.5", "443", testUUID
			l, err := Parse(sharedLink(t, tc.fields))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			for k, v := range tc.want {
				if got := l.Params.Get(k); got != v {
					t.Errorf("%s = %q, want %q", k, got, v)
				}
			}
		})
	}
}

func TestParse_URIForm(t *testing.T) {
	l, err := Parse("vmess://" + testUUID + "@[2001:db8::5]:8443?type=http&security=tls&encryption=aes-128-gcm&sni=a.example.com&path=%2Fh2#Frankfurt+%231")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if l.Name != "Frankfurt #1" || l.Host != "2001:db8::5" || l.Port != 8443 || l.ID != testUUID || l.Cipher != "aes-128-gcm" {
		t.Fatalf("link = %+v", l)
	}
	if l.Params.Get("type") != "h2" || l.Params.Get("path") != "/h2" || l.Params.Get("sni") != "a.example.com" {
		t.Fatalf("params = %v", l.Params)
	}
}

func TestParse_Refuses(t *testing.T) {
	cases := map[string]string{
		"not_base64":   "vmess://%%%",
		"not_json":     "vmess://" + base64.StdEncoding.EncodeToString([]byte("not json")),
		"oversized":    "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"ps":"`+strings.Repeat("a", 64<<10)+`"}`)),
		"uri_bad_port": "vmess://" + testUUID + "@h.example.com:x",
		"not_vmess":    "vless://" + testUUID + "@h.example.com:443",
	}
	for name, link := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(link); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

// serverinfo names a server from a link the engine refuses.
func TestParse_FillsWhatItReads(t *testing.T) {
	l, err := Parse(sharedLink(t, map[string]any{"ps": "Named", "add": "vm.example.com", "port": "0", "id": testUUID}))
	if err == nil {
		t.Fatal("want an error for port 0")
	}
	if l.Name != "Named" || l.Host != "vm.example.com" {
		t.Fatalf("link = %+v", l)
	}
}

// A remark after '#' may hold '@'; the payload before it decides the form.
func TestParse_SharedJSONWithAtInRemark(t *testing.T) {
	l, err := Parse(sharedLink(t, map[string]any{"add": "vm.example.com", "port": "443", "id": testUUID}) + "#me@home")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if l.Host != "vm.example.com" || l.Port != 443 {
		t.Fatalf("link = %+v", l)
	}
}

func TestParse_WrongTypedFieldIsNamed(t *testing.T) {
	_, err := Parse(sharedLink(t, map[string]any{"add": "vm.example.com", "port": "443", "id": testUUID, "tls": true}))
	if err == nil || !strings.Contains(err.Error(), `"tls"`) {
		t.Fatalf("err = %v, want one naming the tls field", err)
	}
}

func TestParse_SharedJSONSecurityAndAuthority(t *testing.T) {
	l, err := Parse(sharedLink(t, map[string]any{
		"add": "example.com", "port": 443, "id": testUUID,
		"net": "grpc", "host": "legacy.example.com", "authority": "auth.example.com", "mode": "multi",
		"tls": "reality", "pbk": "public-key", "sid": "abcd", "spx": "/spider",
		"pqv": "verify-key", "ech": "AAH+", "cs": "suite", "allowInsecure": true,
		"fm": map[string]any{"tcp": []any{}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"security": "reality", "pbk": "public-key", "sid": "abcd", "spx": "/spider",
		"pqv": "verify-key", "ech": "AAH+", "cs": "suite", "allowInsecure": "1",
		"fm": `{"tcp":[]}`, "authority": "auth.example.com", "mode": "multi",
	} {
		if got := l.Params.Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestParse_SharedJSONXHTTP(t *testing.T) {
	for _, tc := range []struct {
		name string
		data map[string]any
		want string
	}{
		{"flat", map[string]any{"xPaddingBytes": 37, "x_padding_bytes": "52", "noGRPCHeader": true, "xmux": map[string]any{"maxConcurrency": "8"}}, `{"noGRPCHeader":true,"xPaddingBytes":37,"xmux":{"maxConcurrency":"8"}}`},
		{"snake case", map[string]any{"x_padding_bytes": "37"}, `{"xPaddingBytes":"37"}`},
		{"nested", map[string]any{"extra": map[string]any{"headers": map[string]string{"X-Test": "a+b;50%off"}, "xPaddingBytes": "37"}, "xPaddingBytes": 52}, `{"headers":{"X-Test":"a+b;50%off"},"xPaddingBytes":"37"}`},
		{"text", map[string]any{"extra": `{"xPaddingBytes":"37"}`}, `{"xPaddingBytes":"37"}`},
		{"flat beside an empty nested", map[string]any{"xPaddingBytes": 37, "sit": "number", "sil": "12", "extra": map[string]any{}}, `{"sil":"12","sit":"number","xPaddingBytes":37}`},
		{"flat beside nested", map[string]any{"xPaddingBytes": 37, "sessionIDPlacement": "path", "extra": map[string]any{"sessionPlacement": "query"}}, `{"sessionPlacement":"query","xPaddingBytes":37}`},
		{"settings that say nothing", map[string]any{"headers": "", "xmux": map[string]any{}, "noGRPCHeader": "false", "noSSEHeader": false, "downloadSettings": map[string]any{}, "extra": map[string]any{"xPaddingBytes": ""}}, ""},
		{"extra of another type", map[string]any{"extra": false}, ""},
		{"extra list", map[string]any{"extra": []any{}}, ""},
		{"extra word", map[string]any{"extra": "none"}, ""},
		{"download without a certificate check", map[string]any{"extra": map[string]any{"xPaddingBytes": 37, "downloadSettings": map[string]any{"address": "a", "tlsSettings": map[string]any{"allowInsecure": true}}}}, `{"xPaddingBytes":37}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.data["add"], tc.data["port"], tc.data["id"] = "example.com", 443, testUUID
			tc.data["net"], tc.data["mode"] = "splithttp", "packet-up"
			l, err := Parse(sharedLink(t, tc.data))
			if err != nil {
				t.Fatal(err)
			}
			if l.Params.Get("mode") != "packet-up" || l.Params.Get("extra") != tc.want {
				t.Fatalf("mode = %q, extra = %q", l.Params.Get("mode"), l.Params.Get("extra"))
			}
		})
	}
}

func TestParse_SharedJSONMode(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields map[string]any
		want   string
	}{
		{"Xboard names the network in type", map[string]any{"net": "xhttp", "type": "xhttp", "mode": "stream-up"}, "stream-up"},
		{"HiddifyPanel names no mode", map[string]any{"net": "xhttp", "type": "none"}, ""},
		{"Marzban names it in type", map[string]any{"net": "xhttp", "type": "packet-up"}, "packet-up"},
		{"a mode no client knows", map[string]any{"net": "xhttp", "type": "none", "mode": "connect"}, ""},
		{"Marzban's multi beside a header type", map[string]any{"net": "grpc", "type": "none", "mode": "multi"}, "multi"},
		{"3x-ui's multi", map[string]any{"net": "grpc", "type": "multi", "mode": "gun"}, "multi"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.fields["add"], tc.fields["port"], tc.fields["id"] = "example.com", 443, testUUID
			l, err := Parse(sharedLink(t, tc.fields))
			if err != nil || l.Params.Get("mode") != tc.want {
				t.Fatalf("mode = %q, err = %v, want %q", l.Params.Get("mode"), err, tc.want)
			}
		})
	}
}

func TestParse_SharedJSONOptionalSettings(t *testing.T) {
	for _, tc := range []struct {
		key  string
		in   any
		want string
	}{
		{"fragment", "10-20,10-20,tlshello", "10-20,10-20,tlshello"},
		{"heartbeatPeriod", 17, "17"},
		{"heartbeatPeriod", "often", ""},
		{"allow_insecure", true, "1"},
		{"allow_insecure", 1, "1"},
		{"allowInsecure", false, ""},
		{"allowInsecure", []any{}, ""},
		{"ech", "https://1.1.1.1/dns-query", "https://1.1.1.1/dns-query"},
		{"ech", false, ""},
		{"ech", "", ""},
		{"ech", map[string]any{}, ""},
		{"ech", true, "true"},
		{"ech", "1", "1"},
		{"ech", "not a list", "not a list"},
		{"ech", []any{"https://1.1.1.1/dns-query"}, `["https://1.1.1.1/dns-query"]`},
		{"sid", []any{}, ""},
		{"pbk", []any{}, ""},
		{"authority", []any{}, ""},
		{"fm", false, ""},
		{"fm", []any{}, ""},
	} {
		l, err := Parse(sharedLink(t, map[string]any{
			"add": "example.com", "port": 443, "id": testUUID, "net": "ws", "tls": "tls", tc.key: tc.in,
		}))
		if err != nil || l.Params.Get(tc.key) != tc.want {
			t.Errorf("%s %v = %q, err = %v, want %q", tc.key, tc.in, l.Params.Get(tc.key), err, tc.want)
		}
	}
}

func TestParse_SharedJSONErrorKeepsValuesOut(t *testing.T) {
	_, err := Parse(sharedLink(t, map[string]any{
		"add": "example.com", "port": "port-secret", "aid": "aid-secret", "id": testUUID,
		"fm": []string{"mask-secret"}, "pqv": map[string]string{"key": "key-secret"},
		"net": "xhttp", "extra": []string{"extra-secret"},
	}))
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("expected an error without field values, got %v", err)
	}
}

func TestParse_URIErrorKeepsTheLinkOut(t *testing.T) {
	_, err := Parse("vmess://" + testUUID + ":Pa55/word@h.example.com:443")
	if err == nil || strings.Contains(err.Error(), testUUID) || strings.Contains(err.Error(), "Pa55") {
		t.Fatalf("err = %v", err)
	}
}

func TestParse_URIQueryPreservesSemicolonRawPercentAndPlus(t *testing.T) {
	link := "vmess://" + testUUID + `@203.0.113.5:443?type=xhttp&security=tls&path=/a;b&extra={"headers":{"X-Note":"a+b;50%off"}}`
	l, err := Parse(link)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := l.Params.Get("path"); got != "/a;b" {
		t.Fatalf("path = %q, want /a;b", got)
	}
	wantExtra := `{"headers":{"X-Note":"a b;50%off"}}`
	if got := l.Params.Get("extra"); got != wantExtra {
		t.Fatalf("extra = %q, want %q", got, wantExtra)
	}
}
