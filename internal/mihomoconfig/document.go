//go:build !no_mihomo

package mihomoconfig

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/tls"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/mierulink"
	"github.com/glitch-vpn/libglitchcore/internal/vlessencryption"
	"github.com/glitch-vpn/libglitchcore/internal/vmesslink"
)

var documentNetworks = map[string][]string{
	"vless":  {"tcp", "raw", "ws", "http", "h2", "grpc", "xhttp"},
	"vmess":  {"tcp", "raw", "ws", "http", "h2", "grpc"},
	"trojan": {"tcp", "raw", "ws", "grpc"},
	"ss":     {"tcp", "raw"}, "ssr": {"tcp", "raw"}, "socks5": {"tcp", "raw"}, "http": {"tcp", "raw"}, "anytls": {"tcp", "raw"},
	"hysteria2": {"udp"}, "tuic": {"udp"}, "mieru": nil,
}

var validRate = regexp.MustCompile(`^0*[1-9][0-9]*(\s*[KMGT]?[Bb]ps)?$`)

// mihomo reads "mbps" as zero, which turns off rate negotiation.
var rateUnits = strings.NewReplacer("kbps", "Kbps", "mbps", "Mbps", "gbps", "Gbps", "tbps", "Tbps")

var errDocumentProxy = linkverdict.New(linkverdict.Invalid, "invalid mihomo proxy settings")

func documentPath(link, name, fingerprint string) (path []map[string]any, err error) {
	// Adapter errors (including decoder panics) can quote arbitrary provider data.
	defer func() {
		if recover() != nil {
			path, err = nil, errDocumentProxy
		}
	}()
	doc, err := documentlink.Parse(link)
	if err != nil {
		return nil, linkverdict.New(linkverdict.Malformed, "invalid mihomo document")
	}
	for i := len(doc.Outbounds) - 1; i >= 0; i-- {
		entry := doc.Outbounds[i]
		protocol, ok := entry["type"].(string)
		if !ok {
			return nil, linkverdict.UnsupportedDocument()
		}
		if protocol == "hysteria" {
			return nil, errHysteria1
		}
		networks, ok := documentNetworks[protocol]
		if !ok {
			return nil, linkverdict.New(linkverdict.Protocol, "unsupported mihomo proxy type")
		}
		value, err := documentValue(entry, "", false)
		if err != nil {
			return nil, err
		}
		p := value.(map[string]any)
		p["name"], p["udp"] = name, true
		if network := p["network"]; network == "mkcp" || network == "kcp" || network == "mekya" {
			// A connection of theirs outlives its close, and mekya's holds the stop.
			return nil, unsupportedOption(textOption(network))
		}
		if network := p["network"]; network != nil && network != "" && !slices.Contains(networks, textOption(network)) {
			return nil, unsupportedOption("network")
		}
		if err := documentServer(p, protocol, fingerprint); err != nil {
			return nil, err
		}
		if i < len(doc.Outbounds)-1 {
			if err := refuseEchLookup(p); err != nil {
				return nil, err
			}
		}
		// Check every adapter before resolving even the first dependency.
		if err := checkProxy(p); err != nil {
			return nil, errDocumentProxy
		}
		path = append(path, p)
	}
	return path, nil
}

func textOption(raw any) string {
	switch n := raw.(type) {
	case nil:
		return ""
	case float64:
		return strconv.FormatFloat(n, 'E', -1, 64)
	default:
		return fmt.Sprint(raw)
	}
}

func object(raw any) map[string]any { p, _ := raw.(map[string]any); return p }

func documentKey(key string, plugin bool) string {
	return strings.Map(func(r rune) rune {
		switch {
		// The obfs decoder has no key replacer.
		case r == '_' && !plugin:
			return '-'
		case r >= 'A' && r <= 'Z':
			return r + 32
		case r == '\u017f':
			return 's'
		case r == '\u212a':
			return 'k'
		}
		return r
	}, key)
}

func documentValue(value any, parent string, plugin bool) (any, error) {
	switch v := value.(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n, nil
		}
		if n, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
			return n, nil
		}
		return v.Float64()
	case []any:
		for i, entry := range v {
			item, err := documentValue(entry, "", plugin)
			if err != nil {
				return nil, err
			}
			v[i] = item
		}
	case map[string]any:
		p := make(map[string]any, len(v))
		for key, raw := range v {
			if raw == nil {
				continue
			}
			k := documentKey(key, plugin)
			// Header names are data, not option keys.
			if parent == "headers" || parent == "ws-headers" {
				item, err := documentValue(raw, "", plugin)
				if err != nil {
					return nil, err
				}
				p[key] = item
				continue
			}
			switch k {
			case "interface-name", "routing-mark", "ip-stack", "brutal-opts", "mark", "interface", "bind-interface":
				continue
			case "listeners", "proxy-providers", "rule-providers", "proxy-groups", "proxies", "tun", "external-controller",
				"mixed-port", "socks-port", "redir-port", "tproxy-port", "bind-address", "dns", "dialer-proxy",
				"providers", "socket", "listen", "certificate-file", "key-file", "sockopt", "dialer", "unix-socket", "proxy-provider":
				return nil, linkverdict.New(linkverdict.Unsafe, "disallowed mihomo "+k)
			}
			item, err := documentValue(raw, k, plugin || k == "plugin-opts")
			if err != nil {
				return nil, err
			}
			if k == "realm-opts" || k == "tlsmirror-opts" {
				opts := object(item)
				if opts != nil && (len(opts) == 0 || k == "realm-opts" && opts["enable"] == false) {
					continue
				}
				return nil, unsupportedOption(k)
			}
			p[k] = item
		}
		// A failed inline parse makes mihomo retry both values as file paths.
		if parent != "headers" && parent != "ws-headers" && (p["certificate"] != nil || p["private-key"] != nil) {
			cert, cok := p["certificate"].(string)
			key, kok := p["private-key"].(string)
			if cert == "" && key == "" && (cok || p["certificate"] == nil) && (kok || p["private-key"] == nil) {
				delete(p, "certificate")
				delete(p, "private-key")
			} else if len(key) > 8<<10 {
				// Bound private-key work before the TLS parser validates RSA parameters.
				return nil, linkverdict.New(linkverdict.Unsafe, "inline private-key exceeds size limit")
			} else if _, err := tls.X509KeyPair([]byte(cert), []byte(key)); err != nil || !cok || !kok {
				return nil, linkverdict.New(linkverdict.Unsafe, "expected an inline certificate and private-key pair")
			}
		}
		if parent != "headers" && parent != "ws-headers" {
			for _, k := range []string{"enable", "enabled", "tls", "skip-cert-verify", "udp-over-tcp"} {
				switch n := p[k].(type) {
				case int64:
					p[k] = n != 0
				case uint64:
					p[k] = n != 0
				}
			}
		}
		if err := boundDocumentOptions(p, parent); err != nil {
			return nil, err
		}
		return p, nil
	}
	return value, nil
}

func validDocumentHost(raw any) bool {
	host, ok := raw.(string)
	if !ok || host == "" || len(host) > 253 {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return false
			}
		}
	}
	return true
}

func documentInt(value any) (int, bool) {
	if f, ok := value.(float64); ok {
		return int(f), float64(int(f)) == f && f >= 0 && f <= 1<<31-1
	}
	n, err := strconv.ParseUint(textOption(value), 0, 31)
	return int(n), err == nil
}

func documentEndpoint(p map[string]any, protocol string) error {
	if !validDocumentHost(p["server"]) {
		return linkverdict.New(linkverdict.Invalid, "invalid mihomo server address")
	}
	ranges := ""
	switch protocol {
	case "hysteria2":
		ranges = strings.ReplaceAll(textOption(p["ports"]), "/", ",")
	case "mieru":
		ranges = textOption(p["port-range"])
	}
	if ranges != "" {
		total := 0
		for part := range strings.SplitSeq(ranges, ",") {
			lo, hi, pair := strings.Cut(part, "-")
			lo, hi = strings.TrimSpace(lo), strings.TrimSpace(hi)
			if !pair {
				hi = lo
			}
			a, e1 := strconv.ParseUint(lo, 10, 16)
			b, e2 := strconv.ParseUint(hi, 10, 16)
			total += int(b) - int(a) + 1
			if e1 != nil || e2 != nil || a == 0 || a > b || total > 65535 || protocol == "mieru" && total > mierulink.MaxPorts {
				return unsupportedOption("port range")
			}
		}
	}
	port, ok := documentInt(p["port"])
	if ranges != "" && (p["port"] == nil || ok && port == 0) {
		return nil
	}
	if !ok || port < 1 || port > 65535 {
		return linkverdict.New(linkverdict.Invalid, "invalid mihomo port")
	}
	p["port"] = port
	return nil
}

func documentServer(p map[string]any, protocol, fp string) error {
	if err := documentEndpoint(p, protocol); err != nil {
		return err
	}
	if protocol == "hysteria2" {
		p["handshake-timeout"] = hysteria2Handshake
		for _, key := range []string{"up", "down"} {
			rate := rateUnits.Replace(strings.TrimSpace(textOption(p[key])))
			if rate == "" || rate == "0" {
				continue
			}
			if !validRate.MatchString(rate) {
				return unsupportedOption(key)
			}
			if !strings.Contains(rate, "ps") {
				if _, err := strconv.ParseUint(rate, 10, 31); err != nil {
					return unsupportedOption(key)
				}
			}
			p[key] = rate
		}
	}
	switch protocol {
	case "hysteria2":
		switch p["obfs"] {
		case "none":
			delete(p, "obfs")
		case nil, "", "gecko", "salamander":
		default:
			return unsupportedOption("obfs")
		}
	case "http":
		return errHTTPProxyOnMihomo
	case "socks5":
		if sni := textOption(p["sni"]); sni != "" && p["tls"] == true && !strings.EqualFold(sni, textOption(p["server"])) {
			return unsupportedOption("SOCKS sni")
		}
	case "anytls":
		// Offline checks turn reuse off before decoding the adapter.
		switch p["disable-reuse"].(type) {
		case nil, bool, int64, uint64:
		default:
			return unsupportedOption("disable-reuse")
		}
	case "ss":
		switch p["plugin"] {
		case nil, "", "obfs", "v2ray-plugin", "shadow-tls", "restls", "jls":
		case "kcptun", "gost", "gost-plugin":
			// kcptun's Client.Close leaves the multiplexed sessions sending keepalives.
			return unsupportedOption(textOption(p["plugin"]))
		default:
			return unsupportedOption("plugin")
		}
		opts := object(p["plugin-opts"])
		if p["plugin"] == "shadow-tls" {
			if v := opts["version"]; v != nil {
				if n, ok := documentInt(v); !ok || n < 1 || n > 3 {
					return unsupportedOption("plugin version")
				}
			}
		}
		if pin := opts["fingerprint"]; pin != nil {
			opts["fingerprint"] = textOption(pin)
		}
		if err := validateCertPin(opts); err != nil {
			return err
		}
		if err := documentECH(opts); err != nil {
			return err
		}
	case "tuic":
		if cc := textOption(p["congestion-controller"]); cc != "" && !slices.Contains(tuicCongestionControls, cc) {
			return unsupportedOption("congestion-controller")
		}
		switch p["udp-relay-mode"] {
		case nil, "", "native", "quic":
		default:
			return unsupportedOption("udp-relay-mode")
		}
		if ip := textOption(p["ip"]); ip != "" {
			if a, err := netip.ParseAddr(ip); err != nil || a.Zone() != "" {
				return unsupportedOption("ip")
			}
		}
		if textOption(p["token"]) == "" {
			if _, err := uuid.FromString(textOption(p["uuid"])); err != nil {
				return unsupportedOption("TUIC uuid")
			}
		}
	case "vless":
		if raw := textOption(p["encryption"]); raw != "" {
			value, err := vlessencryption.Normalize(raw)
			if err != nil {
				return unsupportedOption("encryption")
			}
			p["encryption"] = value
		}
		switch p["flow"] {
		case nil, "", "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		default:
			return unsupportedOption("flow")
		}
	}
	if protocol == "tuic" || protocol == "hysteria2" {
		switch p["bbr-profile"] {
		case nil, "", "standard", "aggressive", "conservative":
		default:
			return unsupportedOption("bbr-profile")
		}
	}
	if protocol == "vmess" {
		cipher, err := vmesslink.Cipher(textOption(p["cipher"]))
		if err != nil {
			return err
		}
		p["cipher"] = cipher
	}
	if protocol == "vmess" || protocol == "vless" {
		switch p["packet-encoding"] {
		case nil, "", "none", "xudp", "packet", "packetaddr":
		default:
			return unsupportedOption("packet-encoding")
		}
		if p["network"] == "h2" && strings.Contains(textOption(object(p["h2-opts"])["path"]), "?") {
			return unsupportedOption("h2 path query")
		}
	}
	if p["network"] == "ws" && p["ws-headers"] != nil {
		// The legacy field is decoded but the WebSocket transport reads ws-opts.headers.
		ws := object(p["ws-opts"])
		if ws == nil {
			ws = map[string]any{}
			p["ws-opts"] = ws
		}
		if ws["headers"] == nil {
			ws["headers"] = p["ws-headers"]
		}
	}
	if p["network"] == "grpc" {
		for _, a := range []any{p["authority"], object(p["grpc-opts"])["authority"], object(p["grpc-opts"])["grpc-authority"]} {
			if err := refuseStreamSettings(p, url.Values{"authority": {textOption(a)}}); err != nil {
				return err
			}
		}
	}
	applyProxyFingerprint(p, fp)
	if err := documentTLS(p, protocol); err != nil {
		return err
	}
	if err := validateVision(p); err != nil {
		return err
	}
	if raw := p["fm"]; raw != nil {
		fm, ok := raw.(string)
		if !ok {
			b, err := json.Marshal(raw)
			if err != nil {
				return unsupportedOption("fm")
			}
			fm = string(b)
		}
		if err := refuseMasks(p, url.Values{"fm": {fm}}); err != nil {
			return unsupportedOption("fm")
		}
	}
	if p["network"] == "xhttp" {
		return documentXHTTP(p)
	}
	return nil
}

func documentXHTTP(p map[string]any) error {
	x := object(p["xhttp-opts"])
	if len(textOption(x["uplink-data-key"])) > 256 {
		return unsupportedOption("uplink-data-key")
	}
	switch x["mode"] {
	case nil, "", "auto", "stream-up", "stream-one", "packet-up":
	default:
		return unsupportedOption("xhttp mode")
	}
	for _, field := range []struct {
		key    string
		values []string
	}{
		{"session-placement", []string{"path", "header", "cookie", "query"}},
		{"seq-placement", []string{"path", "header", "cookie", "query"}},
		{"uplink-data-placement", []string{"body", "header", "cookie", "auto"}},
		{"x-padding-placement", []string{"queryInHeader", "cookie", "header", "query"}},
		{"x-padding-method", []string{"repeat-x", "tokenish"}},
	} {
		if v := textOption(x[field.key]); v != "" && !slices.Contains(field.values, v) {
			return unsupportedOption(field.key)
		}
	}
	if ds := object(x["download-settings"]); ds != nil {
		if network := ds["network"]; network != nil && network != "" && network != "xhttp" {
			return unsupportedOption("download network")
		}
		ds["network"] = "xhttp"
		for _, key := range []string{"server", "port", "tls", "alpn", "client-fingerprint", "servername", "reality-opts", "shadow-tls-opts", "restls-opts", "jls-opts"} {
			if ds[key] == nil && p[key] != nil {
				ds[key] = p[key]
			}
		}
		if ds["reuse-settings"] != nil && x["reuse-settings"] == nil {
			// The download manager is only constructed alongside an upload manager.
			x["reuse-settings"] = map[string]any{}
		}
		if err := documentEndpoint(ds, ""); err != nil {
			return err
		}
		if err := documentTLS(ds, "vless"); err != nil {
			return err
		}
	}
	return nil
}

// documentECH reads the list of ech-opts as a link's ech. One that is absent is
// asked for.
func documentECH(p map[string]any) error {
	ech := object(p["ech-opts"])
	config := textOption(ech["config"])
	if ech["enable"] != true || config == "" {
		return nil
	}
	read, err := echOptions(config)
	if err != nil {
		return err
	}
	if read == nil {
		ech["enable"] = false
	}
	ech["config"] = read["config"]
	if ech["config"] == nil {
		delete(ech, "config")
	}
	return nil
}

func documentTLS(p map[string]any, protocol string) error {
	if err := documentECH(p); err != nil {
		return err
	}
	if raw, ok := p["alpn"].([]any); ok {
		var list []string
		for _, v := range raw {
			proto := textOption(v)
			if len(proto) == 0 || len(proto) > 255 {
				return unsupportedOption("alpn")
			}
			list = append(list, proto)
		}
		p["alpn"] = list
	}
	if reality := object(p["reality-opts"]); reality != nil {
		if textOption(reality["public-key"]) == "" {
			if len(reality) > 1 || len(reality) == 1 && reality["public-key"] != "" {
				return unsupportedOption("REALITY public-key")
			}
			// A non-nil download override disables inherited REALITY.
			// The decoder requires public-key even for an empty override.
			reality["public-key"] = ""
		} else {
			if protocol != "vless" && protocol != "vmess" && protocol != "trojan" {
				return unsupportedOption("reality-opts")
			}
			if p["tls"] != nil && p["tls"] != true && protocol != "trojan" {
				return unsupportedOption("REALITY without TLS")
			}
			if textOption(reality["pqv"]) != "" || textOption(p["pqv"]) != "" || textOption(reality["mldsa65-verify"]) != "" {
				return unsupportedOption("REALITY pqv")
			}
			if p["network"] == "ws" {
				return unsupportedOption("REALITY over WebSocket")
			}
			reality["support-x25519mlkem768"] = true
			p["tls"] = true
			if p["client-fingerprint"] == nil || p["client-fingerprint"] == "" || p["client-fingerprint"] == "none" {
				p["client-fingerprint"] = "chrome"
			}
			p["client-fingerprint"] = realityFingerprint(textOption(p["client-fingerprint"]))
		}
	}
	if p["network"] == "xhttp" && isXHTTPH3(p["alpn"]) {
		if p["tls"] != true || textOption(object(p["reality-opts"])["public-key"]) != "" || p["shadow-tls-opts"] != nil || p["restls-opts"] != nil || p["jls-opts"] != nil {
			return unsupportedOption("XHTTP HTTP/3 security")
		}
	}
	if fp := textOption(p["client-fingerprint"]); fp != "" && fp != "none" && !validLinkFingerprint(fp) {
		return unsupportedOption("client-fingerprint")
	}
	if pin := p["fingerprint"]; pin != nil {
		p["fingerprint"] = textOption(pin)
	}
	return validateCertPin(p)
}
