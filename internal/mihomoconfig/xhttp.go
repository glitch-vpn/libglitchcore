package mihomoconfig

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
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
	{"sessionIDKey", "session-key", xhttpString},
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
		return nil, linkverdict.Wrap(linkverdict.Invalid, "invalid XHTTP extra settings", err)
	}
	fields, err := xhttpObject(extra, xhttpExtraPath)
	if err != nil {
		return nil, err
	}
	xhttpIgnoreSessionAliases(fields)
	if err := xhttpMapFields(fields, opts, xhttpExtraPath, xhttpFields); err != nil {
		return nil, err
	}
	if err := xhttpNormalizeUpload(opts); err != nil {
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
			return nil, linkverdict.New(linkverdict.Unsupported, "the XHTTP downloadSettings cannot be used with stream-one mode")
		}
		if err := xhttpCheckSplitRequest(opts); err != nil {
			return nil, err
		}
		ds, err := xhttpDownload(download, proxy, opts)
		if err != nil {
			return nil, err
		}
		opts["download-settings"] = ds
		// mihomo only initializes a download reuse manager when upload reuse is enabled.
		if opts["reuse-settings"] == nil {
			opts["reuse-settings"] = xhttpDefaultReuse()
		}
		if opts["session-table"] == nil || opts["session-table"] == "" {
			opts["session-table"] = "uuid"
		}
	}
	return opts, xhttpRejectFields(fields, xhttpExtraPath, "host", "path", "mode", "noSSEHeader",
		"scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes", "h2Params", "extra")
}

func xhttpIgnoreSessionAliases(fields map[string]any) {
	delete(fields, "sessionplacement")
	delete(fields, "sessionkey")
}

func xhttpNormalizeUpload(opts map[string]any) error {
	packetUp := opts["mode"] == "packet-up"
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
	if table, _ := opts["session-table"].(string); table != "" {
		if table == "uuid" {
			return linkverdict.New(linkverdict.Unsupported, "the XHTTP sessionIDTable uuid is not supported on mihomo")
		}
		if length, _ := opts["session-length"].(string); length == "" {
			return linkverdict.New(linkverdict.Invalid, "the XHTTP sessionIDTable requires sessionIDLength")
		}
	}
	placement := opts["uplink-data-placement"]
	if placement == "header" || placement == "cookie" {
		if !packetUp {
			return linkverdict.New(linkverdict.Invalid, "the XHTTP uplinkDataPlacement requires packet-up mode")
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
			return linkverdict.New(linkverdict.Invalid, "the XHTTP uplinkHTTPMethod GET requires packet-up mode")
		}
		opts["uplink-http-method"] = method
	}
	return nil
}

func xhttpCheckSplitRequest(upload map[string]any) error {
	// mihomo copies these settings onto the GET; xray uses the download stream's config.
	for _, field := range []struct {
		key, source, fallback string
	}{
		{"x-padding-bytes", "xPaddingBytes", "100-1000"},
		{"session-placement", "sessionIDPlacement", "path"},
		{"session-key", "sessionIDKey", ""},
		{"seq-placement", "seqPlacement", "path"},
		{"seq-key", "seqKey", ""},
	} {
		if value, _ := upload[field.key].(string); value != "" && value != field.fallback {
			return linkverdict.Wrap(linkverdict.Unsupported, "mihomo cannot separate this XHTTP setting from the download request",
				fmt.Errorf("%s.%s cannot be separated from downloadSettings on mihomo", xhttpExtraPath, field.source))
		}
	}
	if upload["x-padding-obfs-mode"] == true {
		return linkverdict.Wrap(linkverdict.Unsupported, "mihomo cannot separate XHTTP padding obfuscation from the download request",
			fmt.Errorf("%s.xPaddingObfsMode cannot be separated from downloadSettings on mihomo", xhttpExtraPath))
	}
	return nil
}

func xhttpDownload(fields, proxy, upload map[string]any) (map[string]any, error) {
	const path = xhttpExtraPath + ".downloadSettings"
	// Shared validation already checked the address, port and effective transport.
	server, _ := xhttplink.NormalizeAddress(fields["address"].(string))
	port, _ := xhttpInt(fields["port"])
	ds := map[string]any{
		"server": server, "port": port,
		"client-fingerprint": "",
		"reuse-settings":     map[string]any{},
	}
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
		return nil, linkverdict.New(linkverdict.Invalid, "the XHTTP download has security settings that do not match security")
	}

	// A separate xray stream's security is independent; mihomo inherits omitted options.
	ds["tls"] = security == "tls" || security == "reality"
	for _, key := range []string{"servername", "fingerprint", "name-cert-verify"} {
		if _, inherited := proxy[key]; inherited {
			ds[key] = ""
		}
	}
	if _, inherited := proxy["skip-cert-verify"]; inherited {
		ds["skip-cert-verify"] = false
	}
	if _, inherited := proxy["reality-opts"]; inherited {
		ds["reality-opts"] = map[string]any{"public-key": ""}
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
		return nil, linkverdict.Wrap(linkverdict.Unsupported, "unsupported XHTTP download security", fmt.Errorf("%s.security is not supported on mihomo", path))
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
			return nil, linkverdict.New(linkverdict.Invalid, "cannot combine xhttpSettings and splithttpSettings in an XHTTP download")
		}
		hasTransport = true
		if err := xhttpDownloadTransport(transport, ds, path+"."+name); err != nil {
			return nil, err
		}
	}
	if value, _ := ds["path"].(string); strings.Contains(value, "?") {
		return nil, linkverdict.New(linkverdict.Unsupported, "the XHTTP download path cannot carry a query on mihomo")
	}
	return ds, xhttpRejectFields(fields, path, "sockopt", "finalmask", "rawSettings", "tcpSettings", "kcpSettings",
		"grpcSettings", "wsSettings", "httpupgradeSettings", "hysteriaSettings", "masqueSettings", "xdriveSettings")
}

func xhttpDownloadTransport(fields, ds map[string]any, path string) error {
	if err := xhttpMapFields(fields, ds, path, []xhttpField{
		{"path", "path", xhttpString}, {"host", "host", xhttpString},
	}); err != nil {
		return err
	}
	_, hasExtra := fields["extra"]
	extra, err := xhttpTakeObject(fields, "extra", path)
	if err != nil {
		return err
	}
	effective, effectivePath := fields, path
	if hasExtra {
		// xray replaces the direct settings except host, path, and mode.
		delete(fields, "headers")
		delete(fields, "xmux")
		effective, effectivePath = extra, path+".extra"
	}
	if err := xhttpMapFields(effective, ds, effectivePath, []xhttpField{{"headers", "headers", xhttpHeaders}}); err != nil {
		return err
	}
	ds["reuse-settings"] = xhttpDefaultReuse()
	if err := xhttpReuse(effective, ds, effectivePath); err != nil {
		return err
	}
	xhttpIgnoreSessionAliases(extra)
	xhttpIgnoreSessionAliases(fields)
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
	if ds["skip-cert-verify"] == true {
		return linkverdict.Wrap(linkverdict.Unsupported, "mihomo cannot skip certificate verification for an XHTTP download",
			fmt.Errorf("%s.allowInsecure is not supported on mihomo for xhttp download", path))
	}
	fp, _ := ds["client-fingerprint"].(string)
	switch fp = strings.ToLower(fp); fp {
	case "":
		if !isXHTTPH3(ds["alpn"]) {
			fp = "chrome"
		}
	case "unsafe":
		fp = ""
	default:
		if !validLinkFingerprint(fp) {
			return xhttpInvalid(path + ".fingerprint")
		}
		if isXHTTPH3(ds["alpn"]) {
			return linkverdict.New(linkverdict.Unsupported, "an XHTTP download client fingerprint is not supported with HTTP/3")
		}
	}
	if alpn, _ := ds["alpn"].([]string); fp != "" && len(alpn) == 1 && alpn[0] == "http/1.1" {
		return linkverdict.Wrap(linkverdict.Unsupported, "mihomo cannot enforce HTTP/1.1 ALPN with an XHTTP download client fingerprint",
			fmt.Errorf("%s.fingerprint cannot enforce HTTP/1.1 ALPN on mihomo", path))
	}
	ds["client-fingerprint"] = fp
	if raw, ok := fields["echconfiglist"]; ok {
		value, ok := raw.(string)
		if !ok {
			return xhttpInvalid(path + ".echConfigList")
		}
		if value = strings.TrimSpace(value); value != "" {
			if _, err := base64.StdEncoding.DecodeString(value); err != nil {
				return linkverdict.New(linkverdict.Invalid, "the XHTTP download echConfigList must be a static base64 ECHConfigList")
			}
			ds["ech-opts"] = map[string]any{"enable": true, "config": value}
		}
		delete(fields, "echconfiglist")
	}
	if err := validateCertPin(ds); err != nil {
		return err
	}
	return xhttpRejectFields(fields, path, "certificates", "enableSessionResumption", "disableSystemRoot", "minVersion", "maxVersion",
		"cipherSuites", "rejectUnknownSni", "curvePreferences", "masterKeyLog", "echServerKeys", "echSockopt", "useSystemCA")
}

func xhttpDownloadReality(fields, ds map[string]any, path string) error {
	reality := map[string]any{"support-x25519mlkem768": true}
	if err := xhttpMapFields(fields, ds, path, []xhttpField{
		{"serverName", "servername", xhttpString}, {"fingerprint", "client-fingerprint", xhttpString},
	}); err != nil {
		return err
	}
	fp, _ := ds["client-fingerprint"].(string)
	fp = strings.ToLower(fp)
	if fp == "" {
		fp = "chrome"
	}
	if !validLinkFingerprint(fp) {
		return xhttpInvalid(path + ".fingerprint")
	}
	ds["client-fingerprint"] = realityFingerprint(fp)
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
		return linkverdict.New(linkverdict.Invalid, "the XHTTP download realitySettings requires a public key")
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

func xhttpObject(raw any, path string) (map[string]any, error) {
	obj, ok := raw.(xhttplink.Object)
	if !ok {
		return nil, xhttpInvalid(path)
	}
	fields := make(map[string]any, len(obj))
	for _, field := range obj {
		k := xhttplink.FoldName(field.Name)
		if _, exists := fields[k]; exists {
			return nil, linkverdict.Wrap(linkverdict.Invalid, "duplicate field in XHTTP settings", fmt.Errorf("%s contains a duplicate field", path))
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
			return linkverdict.Wrap(linkverdict.Unsupported, "mihomo does not support this XHTTP setting", fmt.Errorf("%s.%s is not supported on mihomo", path, name))
		}
	}
	if len(fields) != 0 {
		return linkverdict.Wrap(linkverdict.Unsupported, "mihomo does not support this XHTTP setting", fmt.Errorf("%s contains an unsupported field", path))
	}
	return nil
}

func xhttpInvalid(path string) error {
	return linkverdict.Wrap(linkverdict.Invalid, "invalid XHTTP setting", fmt.Errorf("%s has an invalid value", path))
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
	if xhttpRangeIsSet(mapped["max-connections"]) && xhttpRangeIsSet(mapped["max-concurrency"]) {
		return linkverdict.Wrap(linkverdict.Invalid, "cannot combine maxConnections and maxConcurrency in XHTTP xmux",
			fmt.Errorf("%s.xmux cannot combine maxConnections and maxConcurrency", path))
	}
	keepAlive, _ := mapped["h-keep-alive-period"].(int)
	nonzero := keepAlive != 0
	for _, value := range mapped {
		nonzero = nonzero || xhttpRangeIsSet(value)
	}
	if !nonzero {
		mapped = xhttpDefaultReuse()
	}
	opts["reuse-settings"] = mapped
	return xhttpRejectFields(reuse, path+".xmux")
}

func xhttpRangeIsSet(raw any) bool {
	value, _ := raw.(string)
	return value != "" && value != "0"
}

func xhttpDefaultReuse() map[string]any {
	return map[string]any{
		"max-connections":     "3",
		"h-max-request-times": "600-900",
		"h-max-reusable-secs": "1800-3000",
	}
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
		if v == "0" && minimum > 0 {
			return "", true
		}
		if v == "" {
			return v, true
		}
		first, last, ranged := strings.Cut(v, "-")
		start, err := strconv.ParseUint(first, 10, 31)
		if err != nil || int(start) < minimum || int(start) > maximum {
			return nil, false
		}
		if ranged {
			end, err := strconv.ParseUint(last, 10, 31)
			if err != nil || end < start || int(end) > maximum || end-start+1 > 1<<31-1 {
				return nil, false
			}
			if start != end {
				return strconv.FormatUint(start, 10) + "-" + strconv.FormatUint(end, 10), true
			}
		}
		return strconv.FormatUint(start, 10), true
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
