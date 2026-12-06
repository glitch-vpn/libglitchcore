package mihomoconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

const xhttpTestLink = "vless://01234567-89ab-cdef-0123-456789abcdef@entry.example:443?"
const xhttpTestDownload = `"address":"down.example","port":8443,"network":"xhttp"`

func TestVlessXHTTPWithoutExtra(t *testing.T) {
	tests := []struct {
		query string
		opts  map[string]any
	}{
		{"", map[string]any{}},
		{"&path=%2Fup&host=front.example&mode=packet-up", map[string]any{"path": "/up", "host": "front.example", "mode": "packet-up"}},
	}
	for _, tt := range tests {
		for _, network := range []string{"xhttp", "SplitHTTP"} {
			query := "type=" + network + "&security=tls&sni=entry.example&fp=chrome&alpn=h2" + tt.query
			got, err := vlessProxy(xhttpTestLink+query, "node")
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"name": "node", "type": "vless", "server": "entry.example", "port": 443,
				"uuid": "01234567-89ab-cdef-0123-456789abcdef", "udp": true, "network": "xhttp",
				"tls": true, "servername": "entry.example", "client-fingerprint": "chrome",
				"alpn": []string{"h2"}, "xhttp-opts": tt.opts,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("proxy map = %#v, want %#v", got, want)
			}
		}
	}
}

func TestVlessXHTTPExtraFields(t *testing.T) {
	tests := []struct {
		source, value, target string
		want                  any
	}{
		{"headers", `{"X-Test":"a+b%25c"}`, "headers", map[string]string{"X-Test": "a+b%25c"}},
		{"noGRPCHeader", `true`, "no-grpc-header", true},
		{"xPaddingBytes", `"100-200"`, "x-padding-bytes", "100-200"},
		{"xPaddingBytes", `100`, "x-padding-bytes", "100"},
		{"xPaddingObfsMode", `false`, "x-padding-obfs-mode", false},
		{"xPaddingKey", `"p"`, "x-padding-key", "p"},
		{"xPaddingHeader", `"X-Pad"`, "x-padding-header", "X-Pad"},
		{"xPaddingPlacement", `"header"`, "x-padding-placement", "header"},
		{"xPaddingMethod", `"tokenish"`, "x-padding-method", "tokenish"},
		{"uplinkHTTPMethod", `"PUT"`, "uplink-http-method", "PUT"},
		{"sessionIDPlacement", `"query"`, "session-placement", "query"},
		{"sessionPlacement", `"cookie"`, "session-placement", "cookie"},
		{"sessionIDKey", `"sid"`, "session-key", "sid"},
		{"sessionKey", `"s"`, "session-key", "s"},
		{"sessionIDTable", `"Base62"`, "session-table", "Base62"},
		{"sessionIDLength", `12`, "session-length", "12"},
		{"sessionIDLength", `"16-20"`, "session-length", "16-20"},
		{"seqPlacement", `"header"`, "seq-placement", "header"},
		{"seqKey", `"X-Seq"`, "seq-key", "X-Seq"},
		{"uplinkDataPlacement", `"body"`, "uplink-data-placement", "body"},
		{"uplinkDataKey", `"d"`, "uplink-data-key", "d"},
		{"uplinkChunkSize", `2000`, "uplink-chunk-size", "2000"},
		{"scMaxEachPostBytes", `"10000-20000"`, "sc-max-each-post-bytes", "10000-20000"},
		{"scMinPostsIntervalMs", `35`, "sc-min-posts-interval-ms", "35"},
		{"xmux", `{"maxConnections":2,"maxConcurrency":"0","cMaxReuseTimes":4,"hMaxRequestTimes":"500-600","hMaxReusableSecs":900,"hKeepAlivePeriod":-1}`,
			"reuse-settings", map[string]any{"max-connections": "2", "max-concurrency": "0", "c-max-reuse-times": "4",
				"h-max-request-times": "500-600", "h-max-reusable-secs": "900", "h-keep-alive-period": -1}},
	}
	for _, tt := range tests {
		t.Run(tt.source+"/"+tt.value, func(t *testing.T) {
			raw := fmt.Sprintf(`{%q:%s}`, tt.source, tt.value)
			got := xhttpTestOptions(t, url.QueryEscape(raw))
			want := map[string]any{tt.target: tt.want}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("xhttp options = %#v, want %#v", got, want)
			}
		})
	}
}

func TestVlessXHTTPExtraEncoding(t *testing.T) {
	raw := `{"Headers":{"X-Test":"a+b%25c;d"},"sessionIDKey":"canonical","sessionKey":"legacy"}`
	for _, extra := range []string{url.QueryEscape(raw), url.QueryEscape(url.QueryEscape(raw))} {
		got := xhttpTestOptions(t, extra)
		want := map[string]any{"headers": map[string]string{"X-Test": "a+b%25c;d"}, "session-key": "canonical"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("xhttp options = %#v, want %#v", got, want)
		}
	}
	raw = `{"headers":{"X-Test":"50%off;a+b"}}`
	got := xhttpTestOptions(t, raw)
	want := map[string]any{"headers": map[string]string{"X-Test": "50%off;a b"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("xhttp options = %#v, want %#v", got, want)
	}
}

func TestVlessXHTTPDownload(t *testing.T) {
	const pin = "1111111111111111111111111111111111111111111111111111111111111111"
	raw := `{"downloadSettings":{` + xhttpTestDownload + `,"method":"splithttp","security":"tls",
		"tlsSettings":{"serverName":"cert.example","fingerprint":"firefox","alpn":["h2"],"allowInsecure":false,
			"pinnedPeerCertSha256":"` + pin + `","verifyPeerCertByName":"verify.example","echConfigList":"AAEC"},
		"xhttpSettings":{"path":"/down","host":"front.example","headers":{"X-Test":"download"},
			"extra":{"xmux":{"maxConnections":"2-3","hKeepAlivePeriod":20}}}}}`
	got := xhttpTestOptions(t, url.QueryEscape(raw))
	want := map[string]any{
		"reuse-settings": map[string]any{},
		"download-settings": map[string]any{
			"server": "down.example", "port": 8443, "tls": true, "servername": "cert.example",
			"client-fingerprint": "firefox", "alpn": []string{"h2"}, "skip-cert-verify": false,
			"fingerprint": pin, "name-cert-verify": "verify.example",
			"ech-opts": map[string]any{"enable": true, "config": "AAEC"},
			"path":     "/down", "host": "front.example", "headers": map[string]string{"X-Test": "download"},
			"reuse-settings": map[string]any{"max-connections": "2-3", "h-keep-alive-period": 20},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("xhttp options = %#v, want %#v", got, want)
	}
}

func TestVlessXHTTPDownloadRealityAndPlain(t *testing.T) {
	const key = "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8"
	reality := `{"downloadSettings":{` + xhttpTestDownload + `,"security":"REALITY","realitySettings":{
		"password":"` + key + `","shortId":"0123","serverName":"cert.example","fingerprint":"chrome"
	},"splithttpSettings":{"extra":{"headers":{"X-Test":"down"}}}}}`
	got := xhttpTestOptions(t, url.QueryEscape(reality))
	want := map[string]any{"download-settings": map[string]any{
		"server": "down.example", "port": 8443, "tls": true, "servername": "cert.example",
		"client-fingerprint": "chrome", "reality-opts": map[string]any{"public-key": key, "short-id": "0123"},
		"headers": map[string]string{"X-Test": "down"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("REALITY download = %#v, want %#v", got, want)
	}

	extra := url.QueryEscape(`{"downloadSettings":{` + xhttpTestDownload + `,"security":"none"}}`)
	proxy, err := vlessProxy(xhttpTestLink+"type=splithttp&security=reality&sni=up.example&fp=chrome&pbk="+key+"&alpn=h3&extra="+extra, "node")
	if err != nil {
		t.Fatal(err)
	}
	got = proxy["xhttp-opts"].(map[string]any)
	want = map[string]any{"download-settings": map[string]any{
		"server": "down.example", "port": 8443, "tls": false, "alpn": []string{"http/1.1"},
		"servername": "", "client-fingerprint": "", "reality-opts": map[string]any{},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plain download = %#v, want %#v", got, want)
	}
}

func TestVlessXHTTPDownloadDoesNotInheritUploadRequest(t *testing.T) {
	raw := `{"headers":{"Authorization":"upload-only"},"downloadSettings":{` + xhttpTestDownload + `}}`
	got, err := vlessProxy(xhttpTestLink+"type=xhttp&path=%2Fupload-only&host=front.example&extra="+url.QueryEscape(raw), "node")
	if err != nil {
		t.Fatal(err)
	}
	ds := got["xhttp-opts"].(map[string]any)["download-settings"]
	want := map[string]any{
		"server": "down.example", "port": 8443, "tls": false, "alpn": []string{"http/1.1"},
		"path": "", "host": "", "headers": map[string]string{},
	}
	if !reflect.DeepEqual(ds, want) {
		t.Fatalf("download options = %#v, want %#v", ds, want)
	}
}

func TestVlessXHTTPExtraDefaults(t *testing.T) {
	raw := `{"xPaddingObfsMode":true,"uplinkDataPlacement":"cookie","uplinkHTTPMethod":"put"}`
	got := xhttpTestOptions(t, url.QueryEscape(raw))
	want := map[string]any{
		"x-padding-obfs-mode": true, "x-padding-placement": "queryInHeader", "x-padding-key": "x_padding",
		"x-padding-header": "X-Padding", "x-padding-method": "repeat-x",
		"uplink-data-placement": "cookie", "uplink-data-key": "x_data", "uplink-http-method": "PUT",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("upload options = %#v, want %#v", got, want)
	}
}

func TestVlessXHTTPRefusesIncompatibleModes(t *testing.T) {
	for _, tt := range []struct{ query, raw, reason string }{
		{"mode=stream-one", `{"downloadSettings":{` + xhttpTestDownload + `}}`, "cannot be used with stream-one"},
		{"mode=stream-up", `{"uplinkDataPlacement":"header"}`, "uplinkDataPlacement requires packet-up"},
		{"mode=stream-up", `{"uplinkHTTPMethod":"GET"}`, "uplinkHTTPMethod GET requires packet-up"},
	} {
		_, err := vlessProxy(xhttpTestLink+"type=xhttp&"+tt.query+"&extra="+url.QueryEscape(tt.raw), "node")
		if err == nil || !strings.Contains(err.Error(), tt.reason) {
			t.Errorf("%s: got %v, want %s", tt.query, err, tt.reason)
		}
	}
	if _, err := vlessProxy(xhttpTestLink+"type=splithttp&security=reality", "node"); err == nil {
		t.Fatal("splithttp silently accepted REALITY without a key")
	}
}

func TestVlessXHTTPDownloadInlineCertificate(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	inline, err := json.Marshal([]map[string][]string{{
		"certificate": strings.Split(cert, "\n"), "key": strings.Split(key, "\n"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	extra := `{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"certificates":` + string(inline) + `}}}`
	ds := xhttpTestOptions(t, url.QueryEscape(extra))["download-settings"].(map[string]any)
	if ds["certificate"] != cert || ds["private-key"] != key {
		t.Fatal("download certificate or key changed")
	}
}

func TestVlessXHTTPRefusesUncarriedExtra(t *testing.T) {
	tests := []struct{ raw, reason string }{
		{`{`, "invalid xhttp extra JSON"},
		{`[]`, "invalid xhttp download settings"},
		{`{"headers":{"X-Test":["secret-value"]}}`, "extra.headers has an invalid value"},
		{`{"headers":{"Host":"secret-value"}}`, "extra.headers has an invalid value"},
		{`{"xPaddingBytes":"secret-value"}`, "extra.xPaddingBytes has an invalid value"},
		{`{"xPaddingBytes":"1-1000000000"}`, "extra.xPaddingBytes has an invalid value"},
		{`{"sessionIDLength":"1-1000000000"}`, "extra.sessionIDLength has an invalid value"},
		{`{"scMaxEachPostBytes":12.5}`, "extra.scMaxEachPostBytes has an invalid value"},
		{`{"scMaxEachPostBytes":"0-1"}`, "extra.scMaxEachPostBytes has an invalid value"},
		{`{"uplinkDataPlacement":"secret-value"}`, "extra.uplinkDataPlacement has an invalid value"},
		{`{"sessionIDPlacement":"secret-value"}`, "extra.sessionIDPlacement has an invalid value"},
		{`{"seqPlacement":"secret-value"}`, "extra.seqPlacement has an invalid value"},
		{`{"noGRPCHeader":"secret-value"}`, "extra.noGRPCHeader has an invalid value"},
		{`{"noGRPCHeader":true,"NoGRPCHeader":false}`, "extra contains a duplicate field"},
		{`{"secret-value":true}`, "extra contains an unsupported field"},
		{`{"xmux":{"secret-value":"1"}}`, "extra.xmux contains an unsupported field"},
		{`{"xmux":{"maxConcurrency":"0-2147483647"}}`, "extra.xmux.maxConcurrency has an invalid value"},
		{`{"downloadSettings":{"address":"env:secret-value"}}`, "address does not support environment references"},
		{`{"downloadSettings":{"addreſs":"\u0065nv:secret-value",` + xhttpTestDownload + `}}`, "address does not support environment references"},
		{`{"downloadSettings":{"port":8443,"network":"xhttp"}}`, "require an address"},
		{`{"downloadSettings":{"address":"down.example","network":"xhttp"}}`, "require a port"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"method":"tcp"}}`, "require an xhttp transport"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"secret-value"}}`, "downloadSettings.security is not supported"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"tlsSettings":{"serverName":"secret-value"}}}`, "security settings that do not match security"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"reality"}}`, "realitySettings requires a public key"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"xhttpSettings":{"path":"/down?q=secret-value"}}}`, "path cannot carry a query"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"alpn":"h3","fingerprint":"chrome"}}}`, "fingerprint is not supported with HTTP/3"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"fingerprint":"secret-value"}}}`, "tlsSettings.fingerprint has an invalid value"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"pinnedPeerCertSha256":"a,b"}}}`, "pinnedPeerCertSha256 has an invalid value"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"verifyPeerCertByName":"a,b"}}}`, "verifyPeerCertByName has an invalid value"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"echConfigList":"https://dns.example"}}}`, "echConfigList must be a static base64 ECHConfigList"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"certificates":[{},{}]}}}`, "supports only one inline client certificate"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"certificates":[{"keyFile":"secret-value"}]}}}`, "certificates.keyFile is not supported"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"secret-value"}]}}}`, "certificates.certificateFile is not supported"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"certificates":[{"usage":"verify"}]}}}`, "certificates.usage must be encipherment"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"security":"tls","tlsSettings":{"certificates":[{"certificate":["secret-value"],"key":["secret-value"]}]}}}`, "certificates has an invalid value"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"xhttpSettings":{"headers":{},"extra":{"headers":{}}}}}`, "cannot set headers or xmux both directly and in extra"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"xhttpSettings":{},"splithttpSettings":{}}}`, "cannot combine xhttpSettings and splithttpSettings"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"xhttpSettings":{"extra":{"downloadSettings":{}}}}}`, "xhttpSettings.extra.downloadSettings is not supported"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"xhttpSettings":{"extra":{"downloadSettings":{"address":"env:secret-value"}}}}}`, "address does not support environment references"},
		{`{"downloadSettings":{` + xhttpTestDownload + `,"finalmask":{"udp":[{"type":"udphop","settings":{"remotePorts":"443, env:secret-value"}}]}}}`, "remotePorts does not support environment references"},
	}
	for _, field := range []string{"host", "path", "mode", "noSSEHeader", "scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes", "h2Params", "extra"} {
		tests = append(tests, struct{ raw, reason string }{fmt.Sprintf(`{%q:"secret-value"}`, field), "extra." + field + " is not supported"})
	}
	for _, tc := range []struct {
		open, close, path string
		fields            []string
	}{
		{`,`, ``, "downloadSettings", []string{"sockopt", "finalmask", "rawSettings", "tcpSettings", "kcpSettings",
			"grpcSettings", "wsSettings", "httpupgradeSettings", "hysteriaSettings", "masqueSettings", "xdriveSettings"}},
		{`,"xhttpSettings":{`, `}`, "xhttpSettings", []string{"mode", "downloadSettings", "noSSEHeader", "h2Params"}},
		{`,"xhttpSettings":{"extra":{`, `}}`, "xhttpSettings.extra", []string{"path", "host", "extra"}},
		{`,"security":"tls","tlsSettings":{`, `}`, "tlsSettings", []string{"enableSessionResumption", "disableSystemRoot", "minVersion",
			"maxVersion", "cipherSuites", "rejectUnknownSni", "curvePreferences", "masterKeyLog", "echServerKeys", "echSockopt", "useSystemCA"}},
		{`,"security":"reality","realitySettings":{"publicKey":"ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8",`, `}`, "realitySettings",
			[]string{"spiderX", "mldsa65Verify", "show", "masterKeyLog", "target", "dest", "type", "xver", "serverNames", "privateKey",
				"minClientVer", "maxClientVer", "maxTimeDiff", "shortIds", "mldsa65Seed", "limitFallbackUpload", "limitFallbackDownload"}},
	} {
		for _, field := range tc.fields {
			raw := `{"downloadSettings":{` + xhttpTestDownload + tc.open + fmt.Sprintf(`%q:{}`, field) + tc.close + `}}`
			tests = append(tests, struct{ raw, reason string }{raw, tc.path + "." + field + " is not supported"})
		}
	}
	for _, field := range xhttpFields[1:] {
		raw := `{"downloadSettings":{` + xhttpTestDownload + fmt.Sprintf(`,"xhttpSettings":{"extra":{%q:true}}}}`, field.source)
		tests = append(tests, struct{ raw, reason string }{raw, "xhttpSettings.extra." + field.source + " is not supported"})
	}
	for _, tt := range tests {
		t.Run(tt.reason, func(t *testing.T) {
			_, err := vlessProxy(xhttpTestLink+"type=xhttp&extra="+url.QueryEscape(tt.raw), "node")
			if err == nil || !strings.Contains(err.Error(), tt.reason) || strings.Contains(err.Error(), "secret-value") {
				t.Fatalf("error = %v, want reason %q without input values", err, tt.reason)
			}
		})
	}
}

func xhttpTestOptions(t *testing.T, encoded string) map[string]any {
	t.Helper()
	got, err := vlessProxy(xhttpTestLink+"type=xhttp&extra="+encoded, "node")
	if err != nil {
		t.Fatal(err)
	}
	return got["xhttp-opts"].(map[string]any)
}
