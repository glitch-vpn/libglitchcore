// Package sharelink parses URL-shaped share links without letting their
// credentials into an error. It imports no engine.
package sharelink

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ParseURL fails with a fixed message: url.Parse quotes its whole input,
// and even its inner error quotes part of the authority, which in a
// malformed link can be the password. A bad escape in the fragment, the
// server's name, is kept as written and costs no server.
func ParseURL(link, protocol string) (*url.URL, error) {
	link, fragment, _ := strings.Cut(link, "#")
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("%s: malformed link", protocol)
	}
	u.Fragment = unescapeFragment(fragment)
	return u, nil
}

// Remark is the name a link's fragment gives its server, "" for none, read as
// the app reads it: a '+' is a space, as form-encoding generators write one,
// unless the name spells its spaces out, and a '%' that starts no escape is a
// '%'.
func Remark(link string) string {
	_, fragment, _ := strings.Cut(strings.TrimSpace(link), "#")
	if strings.Contains(fragment, "%20") || strings.Contains(fragment, " ") {
		return strings.TrimSpace(unescapeFragment(fragment))
	}
	return strings.TrimSpace(unescapeQuery(fragment))
}

// unescapeFragment keeps a '+', and a '%' that starts no escape.
func unescapeFragment(s string) string {
	return unescapeQuery(strings.ReplaceAll(s, "+", "%2B"))
}

// Parts is a share link cut by hand. UserInfo and Fragment are
// percent-decoded with '+' kept, as a base64 credential needs, and Fragment
// keeps a '%' that starts no escape.
type Parts struct {
	Scheme   string // lowercased
	UserInfo string
	Host     string // without IPv6 brackets
	Port     int    // 0 when the link names none
	RawQuery string
	Fragment string
}

var base64Userinfo = regexp.MustCompile(`^[A-Za-z0-9+/_-]+={0,2}$`)

// readsAsBase64Userinfo reports whether a userinfo holding a '/' or an '@' as
// written is v2rayNG's base64 one: bare base64 that decodes, for a proxy link,
// to a printable login holding a ':', and for a WireGuard link to a 32-byte
// key. Another scheme takes no such userinfo.
func readsAsBase64Userinfo(scheme, raw string) bool {
	if !base64Userinfo.MatchString(raw) {
		return false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		b, err := enc.DecodeString(raw)
		if err != nil {
			continue
		}
		switch scheme {
		case "socks", "socks5", "socks5h", "http", "https":
			login := string(b)
			return utf8.ValidString(login) && strings.Contains(login, ":") && !strings.ContainsFunc(login, unicode.IsControl)
		case "wireguard", "wg":
			return len(b) == 32
		}
		return false
	}
	return false
}

// Split cuts a link as follows, and the app reads links the same way:
//   - the fragment starts at the first '#', and the query at the first '?'
//     before it;
//   - the userinfo runs to the last '@' before the query. When it holds a '/'
//     or an '@' as written, it must be bare base64 (letters, digits, '+', '/',
//     '-', '_', then up to two '=') that decodes, in the standard or the URL
//     alphabet, padded or not, to a valid UTF-8 login with a ':' and no
//     control character for socks, socks5, socks5h, http and https, and to
//     exactly 32 bytes for wireguard and wg; any other link holding one is
//     refused. Otherwise "user:pass@good:80/@evil:80" or "goodexample/@evil:80"
//     would dial evil where a URL parser shows good;
//   - the host and port run to the first '/' after it, and the path is dropped.
//
// A control character fails the link, as written or once the userinfo, the
// fragment or a query value is percent-decoded: a caller may write a part
// into a line-based config or a log line. logfmt's scrubber also takes the
// userinfo to the last '@'. Errors carry no part of the link.
func Split(link, protocol string) (Parts, error) {
	link = strings.TrimSpace(link)
	malformed := fmt.Errorf("%s: malformed link", protocol)
	scheme, rest, ok := strings.Cut(link, "://")
	if !ok || strings.ContainsFunc(link, unicode.IsControl) {
		return Parts{}, malformed
	}
	rest, fragment, _ := strings.Cut(rest, "#")
	rest, rawQuery, _ := strings.Cut(rest, "?")
	p := Parts{Scheme: strings.ToLower(scheme), RawQuery: rawQuery}
	var err error
	if p.Fragment = unescapeFragment(fragment); strings.ContainsFunc(p.Fragment, unicode.IsControl) {
		return Parts{}, malformed
	}
	if query, err := url.QueryUnescape(rawQuery); err != nil || strings.ContainsFunc(query, unicode.IsControl) {
		return Parts{}, malformed
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		raw := rest[:at]
		if strings.ContainsAny(raw, "/@") && !readsAsBase64Userinfo(p.Scheme, raw) {
			return Parts{}, fmt.Errorf("%s: the server address is ambiguous; escape '/' and '@' in the login", protocol)
		}
		if p.UserInfo, err = url.PathUnescape(raw); err != nil || strings.ContainsFunc(p.UserInfo, unicode.IsControl) {
			return Parts{}, malformed
		}
		rest = rest[at+1:]
	}
	hostPort, _, _ := strings.Cut(rest, "/")
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		host, port = strings.Trim(hostPort, "[]"), ""
	}
	if p.Host = host; host == "" {
		return Parts{}, fmt.Errorf("%s: missing server host", protocol)
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 {
			return Parts{}, fmt.Errorf("%s: invalid port", protocol)
		}
		p.Port = n
	}
	return p, nil
}

// ParseQuery splits a link's raw query on '&' only, applies standard query
// decoding (%XX and '+' as space), and keeps any '%' that is not a valid
// escape as a literal '%'. For queries url.ParseQuery accepts without error,
// the result matches url.URL.Query().
func ParseQuery(raw string) url.Values {
	m := make(url.Values)
	for raw != "" {
		var pair string
		pair, raw, _ = strings.Cut(raw, "&")
		if pair == "" {
			continue
		}
		key, val, _ := strings.Cut(pair, "=")
		key = unescapeQuery(key)
		val = unescapeQuery(val)
		m[key] = append(m[key], val)
	}
	return m
}

func unescapeQuery(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			if i+2 < len(s) {
				hi, ok1 := unhex(s[i+1])
				lo, ok2 := unhex(s[i+2])
				if ok1 && ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
			b.WriteByte('%')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// SkipsVerification reports whether a link asks to skip certificate checks;
// share-link generators spell it three ways.
func SkipsVerification(q url.Values) bool {
	for _, k := range []string{"allowInsecure", "insecure", "allow_insecure"} {
		switch strings.ToLower(strings.TrimSpace(q.Get(k))) {
		case "1", "true":
			return true
		}
	}
	return false
}
