package mihomoconfig

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/xhttplink"
)

type xhttpField struct {
	source, target string
	convert        func(any) (any, bool)
}

// Follow common/convert/v.go, retaining values the outbound can carry even when the converter drops them.
var xhttpFields = []xhttpField{
	{"headers", "headers", xhttpHeaders},
	{"noGRPCHeader", "no-grpc-header", xhttpBool},
	{"xPaddingBytes", "x-padding-bytes", xhttpSizedRange(1, 64<<10)},
	{"xPaddingObfsMode", "x-padding-obfs-mode", xhttpBool},
	{"xPaddingKey", "x-padding-key", xhttpString},
	{"xPaddingHeader", "x-padding-header", xhttpString},
	{"xPaddingPlacement", "x-padding-placement", xhttpString},
	{"xPaddingMethod", "x-padding-method", xhttpString},
	{"uplinkHTTPMethod", "uplink-http-method", xhttpString},
	{"sessionIDPlacement", "session-placement", xhttpString},
	{"sessionPlacement", "session-placement", xhttpString},
	{"sessionIDKey", "session-key", xhttpString},
	{"sessionKey", "session-key", xhttpString},
	{"sessionIDTable", "session-table", xhttpString},
	{"sessionIDLength", "session-length", xhttpSizedRange(1, 1024)},
	{"seqPlacement", "seq-placement", xhttpString},
	{"seqKey", "seq-key", xhttpString},
	{"uplinkDataPlacement", "uplink-data-placement", xhttpString},
	{"uplinkDataKey", "uplink-data-key", xhttpString},
	{"uplinkChunkSize", "uplink-chunk-size", xhttpRange},
	{"scMaxEachPostBytes", "sc-max-each-post-bytes", xhttpSizedRange(1, 1<<31-1)},
	{"scMinPostsIntervalMs", "sc-min-posts-interval-ms", xhttpSizedRange(1, 1<<31-1)},
}

var xhttpReuseFields = []xhttpField{
	{"maxConnections", "max-connections", xhttpRange},
	{"maxConcurrency", "max-concurrency", xhttpRange},
	{"cMaxReuseTimes", "c-max-reuse-times", xhttpRange},
	{"hMaxRequestTimes", "h-max-request-times", xhttpRange},
	{"hMaxReusableSecs", "h-max-reusable-secs", xhttpRange},
	{"hKeepAlivePeriod", "h-keep-alive-period", xhttpInt},
}

const xhttpExtraPath = "xhttp extra"

func vlessXHTTPOptions(q url.Values, proxy map[string]any) (map[string]any, error) {
	opts := make(map[string]any)
	for _, k := range []string{"path", "host", "mode"} {
		if v := q.Get(k); v != "" {
			opts[k] = v
		}
	}
	_, extra, err := xhttplink.ParseExtra(q.Get("extra"), nil)
	if err != nil {
		return nil, err
	}
	fields, err := xhttpObject(extra, xhttpExtraPath)
	if err != nil {
		return nil, err
	}
	// The converter prefers the sessionID spelling when both spellings are set.
	for _, pair := range [][2]string{{"sessionidplacement", "sessionplacement"}, {"sessionidkey", "sessionkey"}} {
		if v, ok := fields[pair[0]].(string); ok && v != "" {
			if _, aliasIsString := fields[pair[1]].(string); aliasIsString {
				delete(fields, pair[1])
			}
		} else if v, ok := fields[pair[1]].(string); ok && v != "" && fields[pair[0]] == "" {
			delete(fields, pair[0])
		}
	}
	if err := xhttpMapFields(fields, opts, xhttpExtraPath, xhttpFields); err != nil {
		return nil, err
	}
	if err := xhttpNormalizeUpload(opts, proxy["reality-opts"] != nil); err != nil {
		return nil, err
	}
	if err := xhttpReuse(fields, opts, xhttpExtraPath); err != nil {
		return nil, err
	}
	download, err := xhttpTakeObject(fields, "downloadSettings", xhttpExtraPath)
	if err != nil {
		return nil, err
	}
	if download != nil {
		if opts["mode"] == "stream-one" {
			return nil, fmt.Errorf("%s.downloadSettings cannot be used with stream-one mode", xhttpExtraPath)
		}
		ds, err := xhttpDownload(download, proxy, opts)
		if err != nil {
			return nil, err
		}
		opts["download-settings"] = ds
		// mihomo only initializes a download reuse manager when upload reuse is enabled.
		if ds["reuse-settings"] != nil && opts["reuse-settings"] == nil {
			opts["reuse-settings"] = map[string]any{}
		}
	}
	return opts, xhttpRejectFields(fields, xhttpExtraPath, "host", "path", "mode", "noSSEHeader",
		"scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes", "h2Params", "extra")
}

func xhttpNormalizeUpload(opts map[string]any, reality bool) error {
	mode := opts["mode"]
	packetUp := mode == "packet-up" || ((mode == nil || mode == "auto") && !reality)
	for _, field := range []struct {
		key, name string
		values    []string
	}{
		{"x-padding-placement", "xPaddingPlacement", []string{"cookie", "header", "query", "queryInHeader"}},
		{"x-padding-method", "xPaddingMethod", []string{"repeat-x", "tokenish"}},
		{"session-placement", "sessionIDPlacement", []string{"path", "cookie", "header", "query"}},
		{"seq-placement", "seqPlacement", []string{"path", "cookie", "header", "query"}},
		{"uplink-data-placement", "uplinkDataPlacement", []string{"body", "auto", "cookie", "header"}},
	} {
		if value, _ := opts[field.key].(string); value != "" {
			valid := false
			for _, allowed := range field.values {
				valid = valid || value == allowed
			}
			if !valid {
				return xhttpInvalid(xhttpExtraPath + "." + field.name)
			}
		}
	}
	if opts["x-padding-obfs-mode"] == true {
		for key, fallback := range map[string]string{
			"x-padding-placement": "queryInHeader", "x-padding-key": "x_padding",
			"x-padding-header": "X-Padding", "x-padding-method": "repeat-x",
		} {
			if value, _ := opts[key].(string); value == "" {
				opts[key] = fallback
			}
		}
	}
	placement := opts["uplink-data-placement"]
	if placement == "header" || placement == "cookie" {
		if !packetUp {
			return fmt.Errorf("%s.uplinkDataPlacement requires packet-up mode", xhttpExtraPath)
		}
		if value, _ := opts["uplink-data-key"].(string); value == "" {
			opts["uplink-data-key"] = "X-Data"
			if placement == "cookie" {
				opts["uplink-data-key"] = "x_data"
			}
		}
	}
	if method, _ := opts["uplink-http-method"].(string); method != "" {
		method = strings.ToUpper(method)
		if strings.ContainsFunc(method, func(r rune) bool {
			return !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~", r)
		}) {
			return xhttpInvalid(xhttpExtraPath + ".uplinkHTTPMethod")
		}
		if method == "GET" && !packetUp {
			return fmt.Errorf("%s.uplinkHTTPMethod GET requires packet-up mode", xhttpExtraPath)
		}
		opts["uplink-http-method"] = method
	}
	return nil
}

func xhttpDownload(fields, proxy, upload map[string]any) (map[string]any, error) {
	const path = xhttpExtraPath + ".downloadSettings"
	// Shared validation already checked the address, port and effective transport.
	server, _ := xhttplink.NormalizeAddress(fields["address"].(string))
	port, _ := xhttpInt(fields["port"])
	ds := map[string]any{"server": server, "port": port}
	// Omitted download fields must not send upload headers or its path to another server.
	for _, key := range []string{"host", "path"} {
		if upload[key] != nil {
			ds[key] = ""
		}
	}
	if upload["headers"] != nil {
		ds["headers"] = map[string]string{}
	}
	for _, key := range []string{"address", "port", "network", "method"} {
		delete(fields, key)
	}
	security := ""
	if raw, ok := fields["security"]; ok {
		var valid bool
		security, valid = raw.(string)
		if !valid {
			return nil, xhttpInvalid(path + ".security")
		}
		delete(fields, "security")
	}
	security = strings.ToLower(security)
	tlsFields, err := xhttpTakeObject(fields, "tlsSettings", path)
	if err != nil {
		return nil, err
	}
	realityFields, err := xhttpTakeObject(fields, "realitySettings", path)
	if err != nil {
		return nil, err
	}
	if tlsFields != nil && security != "tls" || realityFields != nil && security != "reality" {
		return nil, fmt.Errorf("%s has security settings that do not match security", path)
	}

	// A separate xray stream's security is independent; mihomo inherits omitted options.
	ds["tls"] = security == "tls" || security == "reality"
	for _, key := range []string{"servername", "client-fingerprint", "fingerprint", "name-cert-verify"} {
		if _, inherited := proxy[key]; inherited {
			ds[key] = ""
		}
	}
	if _, inherited := proxy["skip-cert-verify"]; inherited {
		ds["skip-cert-verify"] = false
	}
	if _, inherited := proxy["reality-opts"]; inherited {
		ds["reality-opts"] = map[string]any{}
	}
	if _, inherited := proxy["ech-opts"]; inherited {
		ds["ech-opts"] = map[string]any{"enable": false}
	}
	if _, inherited := proxy["alpn"]; inherited {
		ds["alpn"] = []string{}
	}
	switch security {
	case "", "none":
		ds["alpn"] = []string{"http/1.1"}
	case "tls":
		if err := xhttpDownloadTLS(tlsFields, ds, path+".tlsSettings"); err != nil {
			return nil, err
		}
	case "reality":
		if err := xhttpDownloadReality(realityFields, ds, path+".realitySettings"); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%s.security is not supported on mihomo", path)
	}

	var hasTransport bool
	for _, name := range []string{"xhttpSettings", "splithttpSettings"} {
		transport, err := xhttpTakeObject(fields, name, path)
		if err != nil {
			return nil, err
		}
		if transport == nil {
			continue
		}
		if hasTransport {
			return nil, fmt.Errorf("%s cannot combine xhttpSettings and splithttpSettings", path)
		}
		hasTransport = true
		if err := xhttpDownloadTransport(transport, ds, path+"."+name); err != nil {
			return nil, err
		}
	}
	if value, _ := ds["path"].(string); strings.Contains(value, "?") {
		return nil, fmt.Errorf("%s path cannot carry a query on mihomo", path)
	}
	return ds, xhttpRejectFields(fields, path, "sockopt", "finalmask", "rawSettings", "tcpSettings", "kcpSettings",
		"grpcSettings", "wsSettings", "httpupgradeSettings", "hysteriaSettings", "masqueSettings", "xdriveSettings")
}

func xhttpDownloadTransport(fields, ds map[string]any, path string) error {
	directHeaders, directReuse := fields["headers"] != nil, fields["xmux"] != nil
	if err := xhttpMapFields(fields, ds, path, []xhttpField{
		{"path", "path", xhttpString}, {"host", "host", xhttpString}, {"headers", "headers", xhttpHeaders},
	}); err != nil {
		return err
	}
	if err := xhttpReuse(fields, ds, path); err != nil {
		return err
	}
	extra, err := xhttpTakeObject(fields, "extra", path)
	if err != nil {
		return err
	}
	if directHeaders && extra["headers"] != nil || directReuse && extra["xmux"] != nil {
		return fmt.Errorf("%s cannot set headers or xmux both directly and in extra", path)
	}
	if err := xhttpMapFields(extra, ds, path+".extra", []xhttpField{{"headers", "headers", xhttpHeaders}}); err != nil {
		return err
	}
	if err := xhttpReuse(extra, ds, path+".extra"); err != nil {
		return err
	}
	refused := []string{"mode", "noSSEHeader", "scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes",
		"h2Params", "downloadSettings", "extra"}
	for _, field := range xhttpFields[1:] {
		refused = append(refused, field.source)
	}
	if err := xhttpRejectFields(extra, path+".extra", append(refused, "path", "host")...); err != nil {
		return err
	}
	return xhttpRejectFields(fields, path, refused...)
}

func xhttpDownloadTLS(fields, ds map[string]any, path string) error {
	if err := xhttpMapFields(fields, ds, path, []xhttpField{
		{"serverName", "servername", xhttpString},
		{"fingerprint", "client-fingerprint", xhttpString},
		{"alpn", "alpn", xhttpALPN},
		{"allowInsecure", "skip-cert-verify", xhttpBool},
		{"pinnedPeerCertSha256", "fingerprint", xhttpSingleString},
		{"verifyPeerCertByName", "name-cert-verify", xhttpSingleString},
	}); err != nil {
		return err
	}
	if fp, _ := ds["client-fingerprint"].(string); fp != "" && fp != "none" {
		if !xhttpClientFingerprint(fp) {
			return xhttpInvalid(path + ".fingerprint")
		}
		if isXHTTPH3(ds["alpn"]) {
			return fmt.Errorf("%s.fingerprint is not supported with HTTP/3", path)
		}
	}
	if raw, ok := fields["echconfiglist"]; ok {
		value, ok := raw.(string)
		if !ok {
			return xhttpInvalid(path + ".echConfigList")
		}
		if value = strings.TrimSpace(value); value != "" {
			if _, err := base64.StdEncoding.DecodeString(value); err != nil {
				return fmt.Errorf("%s.echConfigList must be a static base64 ECHConfigList", path)
			}
			ds["ech-opts"] = map[string]any{"enable": true, "config": value}
		}
		delete(fields, "echconfiglist")
	}
	if raw, ok := fields["certificates"]; ok {
		if err := xhttpCertificate(raw, ds, path+".certificates"); err != nil {
			return err
		}
		delete(fields, "certificates")
	}
	return xhttpRejectFields(fields, path, "enableSessionResumption", "disableSystemRoot", "minVersion", "maxVersion",
		"cipherSuites", "rejectUnknownSni", "curvePreferences", "masterKeyLog", "echServerKeys", "echSockopt", "useSystemCA")
}

func xhttpDownloadReality(fields, ds map[string]any, path string) error {
	reality := make(map[string]any)
	if err := xhttpMapFields(fields, ds, path, []xhttpField{
		{"serverName", "servername", xhttpString}, {"fingerprint", "client-fingerprint", xhttpString},
	}); err != nil {
		return err
	}
	switch fp, _ := ds["client-fingerprint"].(string); {
	case fp == "":
		ds["client-fingerprint"] = "chrome"
	case !xhttpClientFingerprint(fp):
		return xhttpInvalid(path + ".fingerprint")
	}
	if err := xhttpMapFields(fields, reality, path, []xhttpField{
		{"publicKey", "public-key", xhttpString}, {"shortId", "short-id", xhttpString},
	}); err != nil {
		return err
	}
	if password, ok := fields["password"]; ok {
		value, valid := password.(string)
		if !valid {
			return xhttpInvalid(path + ".password")
		}
		if value != "" {
			reality["public-key"] = value
		}
		delete(fields, "password")
	}
	if reality["public-key"] == nil || reality["public-key"] == "" {
		return fmt.Errorf("%s requires a public key", path)
	}
	ds["reality-opts"] = reality
	return xhttpRejectFields(fields, path, "spiderX", "mldsa65Verify", "show", "masterKeyLog", "target", "dest", "type",
		"xver", "serverNames", "privateKey", "minClientVer", "maxClientVer", "maxTimeDiff", "shortIds", "mldsa65Seed",
		"limitFallbackUpload", "limitFallbackDownload")
}

func isXHTTPH3(raw any) bool {
	alpn, _ := raw.([]string)
	return len(alpn) == 1 && alpn[0] == "h3"
}

func xhttpClientFingerprint(fp string) bool {
	switch fp {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random",
		"chrome120", "firefox120", "safari16", "chrome_psk", "chrome_psk_shuffle",
		"chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk", "randomized":
		return true
	}
	return false
}

func xhttpCertificate(raw any, ds map[string]any, path string) error {
	list, ok := raw.([]any)
	if !ok || len(list) > 1 {
		return fmt.Errorf("%s supports only one inline client certificate and key", path)
	}
	if len(list) == 0 {
		return nil
	}
	fields, err := xhttpObject(list[0], path)
	if err != nil {
		return err
	}
	if usage, exists := fields["usage"]; exists {
		if name, ok := usage.(string); !ok || (name != "" && !strings.EqualFold(name, "encipherment")) {
			return fmt.Errorf("%s.usage must be encipherment", path)
		}
		delete(fields, "usage")
	}
	cert, certOK := xhttpStringList(fields["certificate"])
	key, keyOK := xhttpStringList(fields["key"])
	delete(fields, "certificate")
	delete(fields, "key")
	if err := xhttpRejectFields(fields, path, "certificateFile", "keyFile", "ocspStapling", "oneTimeLoading", "buildChain"); err != nil {
		return err
	}
	certPEM, keyPEM := strings.Join(cert, "\n"), strings.Join(key, "\n")
	if !certOK || !keyOK {
		return xhttpInvalid(path)
	}
	// The adapter treats malformed PEM as a file path.
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return xhttpInvalid(path)
	}
	ds["certificate"], ds["private-key"] = certPEM, keyPEM
	return nil
}

func xhttpObject(raw any, path string) (map[string]any, error) {
	obj, ok := raw.(xhttplink.Object)
	if !ok {
		return nil, xhttpInvalid(path)
	}
	fields := make(map[string]any, len(obj))
	for _, field := range obj {
		k := xhttplink.FoldName(field.Name)
		if _, exists := fields[k]; exists {
			return nil, fmt.Errorf("%s contains a duplicate field", path)
		}
		fields[k] = field.Value
	}
	return fields, nil
}

func xhttpTakeObject(fields map[string]any, key, path string) (map[string]any, error) {
	k := strings.ToLower(key)
	raw, exists := fields[k]
	delete(fields, k)
	if !exists || raw == nil {
		return nil, nil
	}
	return xhttpObject(raw, path+"."+key)
}

func xhttpMapFields(fields, dest map[string]any, path string, specs []xhttpField) error {
	for _, spec := range specs {
		key := strings.ToLower(spec.source)
		raw, ok := fields[key]
		if !ok {
			continue
		}
		value, ok := spec.convert(raw)
		if !ok {
			return xhttpInvalid(path + "." + spec.source)
		}
		dest[spec.target] = value
		delete(fields, key)
	}
	return nil
}

func xhttpRejectFields(fields map[string]any, path string, unsupported ...string) error {
	for _, name := range unsupported {
		if _, ok := fields[strings.ToLower(name)]; ok {
			return fmt.Errorf("%s.%s is not supported on mihomo", path, name)
		}
	}
	if len(fields) != 0 {
		return fmt.Errorf("%s contains an unsupported field", path)
	}
	return nil
}

func xhttpInvalid(path string) error {
	return fmt.Errorf("%s has an invalid value", path)
}

func xhttpReuse(fields, opts map[string]any, path string) error {
	reuse, err := xhttpTakeObject(fields, "xmux", path)
	if err != nil || reuse == nil {
		return err
	}
	mapped := make(map[string]any)
	if err := xhttpMapFields(reuse, mapped, path+".xmux", xhttpReuseFields); err != nil {
		return err
	}
	if len(mapped) > 0 {
		opts["reuse-settings"] = mapped
	}
	return xhttpRejectFields(reuse, path+".xmux")
}

func xhttpString(raw any) (any, bool) {
	v, ok := raw.(string)
	return v, ok
}

func xhttpSingleString(raw any) (any, bool) {
	v, ok := raw.(string)
	return strings.TrimSpace(v), ok && !strings.Contains(v, ",")
}

func xhttpBool(raw any) (any, bool) {
	v, ok := raw.(bool)
	return v, ok
}

func xhttpInt(raw any) (any, bool) {
	n, ok := raw.(json.Number)
	if !ok {
		return nil, false
	}
	i, err := strconv.ParseInt(string(n), 10, 32)
	return int(i), err == nil
}

func xhttpRange(raw any) (any, bool) {
	return xhttpSizedRange(0, 1<<31-1)(raw)
}

func xhttpSizedRange(minimum, maximum int) func(any) (any, bool) {
	return func(raw any) (any, bool) {
		return xhttpRangeWithin(raw, minimum, maximum)
	}
}

func xhttpRangeWithin(raw any, minimum, maximum int) (any, bool) {
	if v, ok := raw.(string); ok {
		v = strings.TrimSpace(v)
		if v == "0" && minimum > 0 {
			return "", true
		}
		if v == "" {
			return v, true
		}
		first, last, ranged := strings.Cut(v, "-")
		start, err := strconv.ParseUint(strings.TrimSpace(first), 10, 31)
		if err != nil || int(start) < minimum || int(start) > maximum {
			return nil, false
		}
		if ranged {
			end, err := strconv.ParseUint(strings.TrimSpace(last), 10, 31)
			if err != nil || end < start || int(end) > maximum || end-start+1 > 1<<31-1 {
				return nil, false
			}
		}
		return v, true
	}
	v, ok := xhttpInt(raw)
	if !ok {
		return nil, false
	}
	n := v.(int)
	if n != 0 && n < minimum || n > maximum {
		return nil, false
	}
	if n == 0 && minimum > 0 {
		return "", true
	}
	return strconv.Itoa(n), true
}

func xhttpHeaders(raw any) (any, bool) {
	fields, ok := raw.(xhttplink.Object)
	if !ok {
		return nil, false
	}
	headers, seen := make(map[string]string, len(fields)), make(map[string]bool, len(fields))
	for _, field := range fields {
		value, ok := field.Value.(string)
		key := strings.ToLower(field.Name)
		if !ok || key == "host" || seen[key] {
			return nil, false
		}
		seen[key] = true
		headers[field.Name] = value
	}
	return headers, true
}

func xhttpALPN(raw any) (any, bool) {
	if v, ok := raw.(string); ok {
		return strings.Split(v, ","), true
	}
	return xhttpStringList(raw)
}

func xhttpStringList(raw any) ([]string, bool) {
	list, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	values := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		values = append(values, s)
	}
	return values, true
}
