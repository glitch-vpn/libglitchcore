package sharelink

import (
	"encoding/base64"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

// Shadowsocks is the server a ss:// link names.
type Shadowsocks struct {
	Method, Password, Host string
	Port                   int
	// Params is the query: the SIP003 plugin, or the transport and TLS settings
	// under the keys of a vless:// link, as panels write them.
	Params url.Values
}

// A user info holding a '/' as written: "method:password" with no '@' before
// the '/', or bare base64. Neither can hide a host that a URL parser shows.
var slashedUserInfo = regexp.MustCompile(`^(?:[A-Za-z0-9_-]+:[^@]*/[^/]*|(?:[A-Za-z0-9+/_=-]|%[0-9A-Fa-f]{2})+)$`)

// escapeUserInfoSlashes escapes a '/' that panels write in the user info, in
// standard base64 or in a 2022 key, which a URL parser would take for the
// start of the path. A link whose '@' after a '/' ends no such user info names
// two hosts, and is refused.
func escapeUserInfoSlashes(link string) (string, error) {
	scheme, rest, _ := strings.Cut(link, "://")
	authority, _, _ := strings.Cut(rest, "?")
	at := strings.LastIndex(authority, "@")
	if at < 0 || !strings.Contains(authority[:at], "/") {
		return link, nil
	}
	if !slashedUserInfo.MatchString(authority[:at]) {
		return "", linkverdict.New(linkverdict.Malformed, "the server address is ambiguous; escape '/' and '@' in the login")
	}
	return scheme + "://" + strings.ReplaceAll(authority[:at], "/", "%2F") + rest[at:], nil
}

// ParseShadowsocks reads SIP002's URL form, its user info base64 or
// percent-encoded (SIP022 asks for the latter), and the older
// ss://BASE64(method:password@host:port). The fragment is a name and is not
// read: a bad escape in it costs no server.
func ParseShadowsocks(link string) (Shadowsocks, error) {
	link, _, _ = strings.Cut(strings.TrimSpace(link), "#")
	link, err := escapeUserInfoSlashes(link)
	if err != nil {
		return Shadowsocks{}, err
	}
	u, err := url.Parse(link)
	if err != nil {
		// url.Parse quotes its input, which holds the password.
		return Shadowsocks{}, linkverdict.New(linkverdict.Malformed, "malformed share link")
	}
	var s Shadowsocks
	var port string
	if u.User != nil && u.Hostname() != "" && u.Port() != "" {
		// An IPv6 address written without its brackets ends at the last colon.
		if strings.Count(u.Host, ":") > 1 && !strings.HasPrefix(u.Host, "[") {
			if _, err := netip.ParseAddr(u.Hostname()); err != nil {
				return s, linkverdict.New(linkverdict.Malformed, "invalid Shadowsocks server address")
			}
		}
		s.Method = u.User.Username()
		if password, ok := u.User.Password(); ok {
			s.Password = password
		} else if decoded, err := decodeShadowsocksBase64(s.Method); err == nil {
			s.Method, s.Password, _ = strings.Cut(decoded, ":")
		}
		s.Host, port = u.Hostname(), u.Port()
	} else {
		_, body, _ := strings.Cut(link, "://")
		body, _, _ = strings.Cut(body, "?")
		decoded, err := decodeShadowsocksBase64(body)
		if err != nil {
			return s, err
		}
		at := strings.LastIndex(decoded, "@")
		if at <= 0 {
			return s, linkverdict.New(linkverdict.Malformed, "invalid Shadowsocks payload")
		}
		var ok bool
		if s.Method, s.Password, ok = strings.Cut(decoded[:at], ":"); !ok {
			return s, linkverdict.New(linkverdict.Malformed, "invalid Shadowsocks credentials")
		}
		if s.Host, port, err = net.SplitHostPort(decoded[at+1:]); err != nil {
			return s, linkverdict.New(linkverdict.Malformed, "invalid Shadowsocks server address")
		}
	}
	if n, err := strconv.Atoi(port); err == nil && n > 0 && n <= 65535 {
		s.Port = n
	}
	// The method "none" takes no password.
	if s.Method == "" || s.Password == "" && s.Method != "none" || s.Host == "" || s.Port == 0 {
		return s, linkverdict.New(linkverdict.Malformed, "missing cipher, password, server host or port for Shadowsocks")
	}
	// The query is split on '&' alone: a plugin's own options hold ';'.
	s.Params = ParseQuery(u.RawQuery)
	return s, nil
}

// Plugin is the parameter that puts the server behind a plugin, and its
// settings. SIP002 has one parameter for all; Shadowrocket names some apart.
// gost has no engine here, so an empty one is refused too.
func (s Shadowsocks) Plugin() (key, settings string, err error) {
	for _, k := range []string{"plugin", "shadow-tls", "v2ray-plugin", "gost"} {
		for _, v := range s.Params[k] {
			if v == "" && k != "gost" {
				continue
			}
			if key != "" {
				return "", "", linkverdict.New(linkverdict.Unsupported, "more than one Shadowsocks plugin")
			}
			key, settings = k, v
		}
	}
	return key, settings, nil
}

// WithoutPlugin refuses a server behind a plugin.
func (s Shadowsocks) WithoutPlugin() error {
	key, settings, err := s.Plugin()
	if strings.HasPrefix(settings, "gost") {
		key = "gost"
	}
	if err == nil && key != "" {
		err = linkverdict.New(linkverdict.Unsupported, "unsupported Shadowsocks "+key)
	}
	return err
}

func decodeShadowsocksBase64(s string) (string, error) {
	if decoded, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return string(decoded), nil
	}
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	for _, encoding := range []*base64.Encoding{base64.URLEncoding, base64.StdEncoding} {
		if decoded, err := encoding.DecodeString(s); err == nil {
			return string(decoded), nil
		}
	}
	return "", linkverdict.New(linkverdict.Malformed, "invalid Shadowsocks base64")
}
