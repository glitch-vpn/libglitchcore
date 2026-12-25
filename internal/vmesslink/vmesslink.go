// Package vmesslink reads vmess:// share links in the two forms clients
// write: v2rayN's base64 JSON and the URI form Xray-core proposed
// (XTLS/Xray-core discussion 716). The engines' builders and serverinfo read
// a link through it, so they agree on what it says; it imports no engine.
package vmesslink

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
)

const Scheme = "vmess"
const schemePrefix = Scheme + "://"

// maxSharedJSON bounds the base64 payload; a real one is well under 2 KiB.
const maxSharedJSON = 64 << 10

type Link struct {
	Name    string
	Host    string
	Port    int // 0 when the link's port is unreadable
	ID      string
	AlterID int
	Cipher  string // the link's own value, "auto" when it names none
	// Params holds the transport and TLS settings under the URI form's keys
	// whichever form the link came in: type (tcp | kcp | ws | h2 | quic |
	// grpc | httpupgrade | xhttp), extra, and the TLS and REALITY options.
	Params url.Values
}

// ChecksCertificateAnyway reports a link that asks for no certificate check
// where no engine can skip it: only xray carries VMess over XHTTP, and it always
// checks. Its server still answers when the certificate is good.
func (l Link) ChecksCertificateAnyway() bool {
	return l.Params.Get("type") == "xhttp" && l.Params.Get("security") == "tls" &&
		strings.TrimSpace(l.Params.Get("pcs")) == "" && sharelink.SkipsVerification(l.Params)
}

func IsLink(link string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(link)), schemePrefix)
}

// Parse fills what it can read even when it fails, so a caller that only
// names the server can still use the result.
func Parse(link string) (Link, error) {
	link = strings.TrimSpace(link)
	if !IsLink(link) {
		return Link{}, errors.New("vmess: not a vmess:// link")
	}
	body := link[len(schemePrefix):]
	// base64 has no '@'; the URI form always has one before the host. A
	// remark after '#' may hold one in either form.
	payload, _, _ := strings.Cut(body, "#")
	if strings.Contains(payload, "@") {
		return parseURI(link)
	}
	return parseJSON(payload)
}

// The URI form: vmess://uuid@host:port?type=ws&security=tls&encryption=auto#name.
func parseURI(link string) (Link, error) {
	u, err := sharelink.ParseURL(link, Scheme)
	if err != nil {
		return Link{}, err
	}
	l := Link{
		Name:   strings.TrimSpace(strings.ReplaceAll(u.Fragment, "+", " ")),
		Host:   u.Hostname(),
		Cipher: "auto",
		Params: sharelink.ParseQuery(u.RawQuery),
	}
	if u.User != nil {
		l.ID = u.User.Username()
	}
	if c := strings.TrimSpace(l.Params.Get("encryption")); c != "" {
		l.Cipher = c
	}
	l.Port, err = port(u.Port())
	normalizeNetwork(l.Params)
	return l, err
}

func parseJSON(payload string) (Link, error) {
	payload = strings.TrimSpace(payload)
	if len(payload) > maxSharedJSON {
		return Link{}, fmt.Errorf("vmess: the base64 payload is over %d KiB", maxSharedJSON>>10)
	}
	decoded, err := awgconfig.DecodeBase64Flexible(payload)
	if err != nil {
		return Link{}, errors.New("vmess: neither base64 JSON nor a uuid@host:port link")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(decoded), &fields); err != nil {
		return Link{}, errors.New("vmess: the base64 payload is not a JSON object")
	}
	var errs []error
	field := func(key string) string {
		value, ok := scalar(fields[key])
		if !ok {
			errs = append(errs, fmt.Errorf("vmess: JSON field %q is neither a string nor a number", key))
		}
		return value
	}
	// A server answers without these, so a value of another type is left out.
	optional := func(key string) string {
		value, _ := scalar(fields[key])
		return value
	}

	// The fields of v2rayN's share-link JSON (its wiki, "分享链接格式说明(ver
	// 2)", plus the keys later versions added). ps is the remark as written:
	// a '+' in it is a plus, not a URL-encoded space.
	l := Link{
		Name:   field("ps"),
		Host:   field("add"),
		ID:     field("id"),
		Cipher: "auto",
		Params: url.Values{},
	}
	if c := field("scy"); c != "" {
		l.Cipher = c
	}
	if aid := field("aid"); aid != "" {
		if l.AlterID, err = strconv.Atoi(aid); err != nil || l.AlterID < 0 {
			errs = append(errs, errors.New("vmess: invalid alterId"))
		}
	}
	l.Port, err = port(field("port"))
	errs = append(errs, err)

	p := l.Params
	set := func(k, v string) {
		if v != "" {
			p.Set(k, v)
		}
	}
	network := canonicalNetwork(field("net"))
	// "type", "host" and "path" mean different things per network.
	switch network {
	case "grpc":
		set("serviceName", field("path"))
		set("authority", field("host"))
		set("authority", optional("authority"))
		// The multi mode stands in type (v2rayN, 3x-ui) or in mode (Marzban).
		mode := field("type")
		if strings.EqualFold(optional("mode"), "multi") {
			mode = "multi"
		}
		set("mode", mode)
	case "kcp":
		set("seed", field("path"))
		set("host", field("host"))
		set("mtu", optional("mtu"))
		set("tti", optional("tti"))
		// Whoever writes the packet sizes names every mask in fm, and writes
		// "none" beside a server that wears none.
		header := field("type")
		if sized := p.Has("mtu") || p.Has("tti"); !sized || header != "none" {
			set("headerType", header)
		}
	case "xhttp":
		set("host", field("host"))
		set("path", field("path"))
		// Panels name the mode in type, or the network there and the mode in
		// mode. Without either the client chooses.
		for _, mode := range []string{field("type"), optional("mode")} {
			if slices.Contains(xhttpModes, mode) {
				set("mode", mode)
				break
			}
		}
		set("extra", xhttpExtra(fields))
	default:
		set("headerType", field("type"))
		set("host", field("host"))
		set("path", field("path"))
	}
	set("security", field("tls"))
	for _, key := range []string{"sni", "alpn", "fp", "pcs", "vcn"} {
		set(key, field(key))
	}
	for _, key := range []string{"cs", "pbk", "sid", "spx", "pqv", "fragment"} {
		set(key, optional(key))
	}
	for _, key := range []string{"insecure", "allowInsecure", "allow_insecure"} {
		if string(fields[key]) == "true" {
			set(key, "1")
		} else {
			set(key, optional(key))
		}
	}
	// Without ECH the server's name goes out in clear, so whatever asks for it
	// is handed on, for the engines to refuse what they cannot do.
	if raw := fields["ech"]; saysAnything(raw) {
		ech, ok := scalar(raw)
		if !ok {
			ech = string(raw)
		}
		set("ech", ech)
	}
	if period := optional("heartbeatPeriod"); network == "ws" {
		if _, err := strconv.ParseUint(period, 10, 32); err == nil {
			set("heartbeatPeriod", period)
		}
	}
	if mask := fields["fm"]; len(mask) != 0 && mask[0] == '{' {
		set("fm", string(mask))
	} else {
		set("fm", optional("fm"))
	}
	set("type", network)
	normalizeNetwork(p)
	return l, errors.Join(errs...)
}

// scalar reads a string, or a number as text: v2rayN writes numbers either
// way, depending on version. An absent or null value is empty.
func scalar(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", true
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s), true
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String(), true
	}
	return "", false
}

// xhttpModes are the modes XHTTP clients know.
var xhttpModes = []string{"auto", "packet-up", "stream-up", "stream-one"}

// xhttpFlatKeys are the settings 3x-ui writes beside the connection fields.
var xhttpFlatKeys = []string{
	"headers", "noGRPCHeader", "noSSEHeader", "xPaddingBytes", "xPaddingObfsMode",
	"xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod",
	"uplinkHTTPMethod", "sessionIDPlacement", "sessionIDKey", "sessionIDTable",
	"sessionIDLength", "sessionPlacement", "sessionKey", "sit", "sil", "seqPlacement",
	"seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "scMaxEachPostBytes",
	"scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes",
	"xmux", "downloadSettings", "h2Params",
}

// xhttpOtherNames pairs the two names of one setting.
var xhttpOtherNames = map[string]string{
	"sessionIDPlacement": "sessionPlacement", "sessionPlacement": "sessionIDPlacement",
	"sessionIDKey": "sessionKey", "sessionKey": "sessionIDKey",
	"sessionIDTable": "sit", "sit": "sessionIDTable",
	"sessionIDLength": "sil", "sil": "sessionIDLength",
}

// xhttpExtra joins the XHTTP settings of a link: those nested in extra, as an
// object or as its text, and for what it does not name the flat ones.
func xhttpExtra(fields map[string]json.RawMessage) string {
	raw := fields["extra"]
	var text string
	if json.Unmarshal(raw, &text) == nil {
		raw = json.RawMessage(text)
	}
	var nested map[string]json.RawMessage
	_ = json.Unmarshal(raw, &nested)
	extra := make(map[string]json.RawMessage)
	for key, value := range nested {
		if saysAnything(value) {
			extra[key] = value
		}
	}
	flat := make(map[string]json.RawMessage)
	add := func(key string, value json.RawMessage) {
		if saysAnything(value) && extra[key] == nil && extra[xhttpOtherNames[key]] == nil {
			flat[key] = value
		}
	}
	add("xPaddingBytes", fields["x_padding_bytes"])
	for _, key := range xhttpFlatKeys {
		add(key, fields[key])
	}
	maps.Copy(extra, flat)
	if skipsDownloadCheck(extra["downloadSettings"]) {
		delete(extra, "downloadSettings")
	}
	if len(extra) == 0 {
		return ""
	}
	joined, _ := json.Marshal(extra)
	return string(joined)
}

// saysAnything reports whether a value differs from the setting left out.
func saysAnything(raw json.RawMessage) bool {
	switch string(raw) {
	case "", "null", "false", `""`, `"false"`:
		return false
	}
	return len(raw) < 2 || raw[0] != '{' && raw[0] != '[' || len(bytes.TrimSpace(raw[1:len(raw)-1])) != 0
}

// skipsDownloadCheck reports whether a download asks for no certificate check.
// No engine offers that, and the server answers a download on the upload's
// connection too.
func skipsDownloadCheck(raw json.RawMessage) bool {
	var download struct {
		TLSSettings struct{ AllowInsecure bool }
	}
	_ = json.Unmarshal(raw, &download)
	return download.TLSSettings.AllowInsecure
}

// Cipher is what the engines encrypt with for the cipher a server names. The
// client chooses it and tells the server, and Xray's server closes a connection
// under none, zero or aes-128-cfb, which its own client sends as auto. A name
// that promises another cipher is refused, never weakened.
func Cipher(name string) (string, error) {
	switch name = strings.ToLower(strings.TrimSpace(name)); name {
	case "", "auto", "none", "zero", "aes-128-cfb":
		return "auto", nil
	case "aes-128-gcm", "chacha20-poly1305":
		return name, nil
	}
	return "", linkverdict.New(linkverdict.Unsupported, "unsupported VMess cipher")
}

// normalizeNetwork puts the network under its one name and lowercases the
// keys the builders switch on.
func normalizeNetwork(p url.Values) {
	p.Set("type", canonicalNetwork(p.Get("type")))
	for _, k := range []string{"headerType", "security"} {
		if v := p.Get(k); v != "" {
			p.Set(k, strings.ToLower(strings.TrimSpace(v)))
		}
	}
}

// canonicalNetwork folds the aliases both link forms use: raw is tcp, and
// http means HTTP/2.
func canonicalNetwork(network string) string {
	network = strings.ToLower(strings.TrimSpace(network))
	switch network {
	case "", "raw":
		return "tcp"
	case "http":
		return "h2"
	case "mkcp":
		return "kcp"
	case "websocket":
		return "ws"
	case "splithttp":
		return "xhttp"
	}
	return network
}

func port(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 || n > 65535 {
		return 0, errors.New("vmess: invalid port")
	}
	return n, nil
}
