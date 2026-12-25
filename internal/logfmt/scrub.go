package logfmt

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

const (
	redacted   = "[redacted]"
	secretKeys = `password|passwd|pwd|pass|psk|pre[_-]?shared[_-]?key|private[_-]?key|public[_-]?key|header[_-]?protection[_-]?key|pbk|secret|token|auth[_-]?str|auth|obfs[_-]?password|encryption|decryption|uuid|short[_-]?id|sid`
)

var (
	// A URL inside Go's %q quoting (url.Parse's error) runs to the closing
	// quote: the characters that made it unparsable, a space in a password
	// say, would end the unquoted match early.
	quotedURLPattern = regexp.MustCompile(`(?i)"\b([a-z][a-z0-9+.-]*://(?:[^"\\]|\\.)*)"`)
	urlPattern       = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"<>\x60]+`)
	// "key=value" loses any value; "key: value" only a quoted one, so an error
	// such as "private_key: key is neither hex nor base64" keeps its words -
	// unless the key itself is quoted, as in xray's `invalid "shortId": X`.
	secretAssignPattern    = regexp.MustCompile(`(?i)\b(` + secretKeys + `)(\s*=\s*)(\[redacted\]|"[^"]*"|'[^']*'|[^\s,;&"'})\]]+)`)
	secretQuotedPattern    = regexp.MustCompile(`(?i)\b(` + secretKeys + `)("?\s*:\s*)(\[redacted\]|"[^"]*"|'[^']*')`)
	secretQuotedKeyPattern = regexp.MustCompile(`(?i)"(` + secretKeys + `)("\s*:\s*)(\[redacted\]|[^\s,;&"'})\]]+)`)
	// A VLESS encryption value carries the server's public keys wherever an
	// engine's message quotes it.
	vlessEncryptionPattern = regexp.MustCompile(`mlkem768x25519plus(?:\.[A-Za-z0-9_-]*)+`)
	uuidPattern            = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	// Key material and tokens: base64, base64url or hex, at least 32 long.
	tokenPattern = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}`)
	// Preserve the syntax the pattern scrubbers kept, as well as their marks.
	scrubbedSyntax = regexp.MustCompile(`(?i:\b[a-z][a-z0-9+.-]*://)|(?i:\b(?:` + secretKeys + `)"?\s*[:=]\s*)\[redacted\]|\[redacted\]`)
)

// Share-link schemes carry the credential anywhere in the link (vmess and ss
// encode it whole), so such a link is dropped entire.
var shareLinkSchemes = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "ss": true, "ssr": true,
	"hysteria": true, "hysteria2": true, "hy2": true, "tuic": true,
	"anytls": true, "awg": true, "wireguard": true, "wg": true,
	"mihomo": true, "xray": true,
	"juicity": true, "mieru": true, "mierus": true, "snell": true, "naive": true, "ssh": true,
	"socks": true, "socks4": true, "socks5": true, "socks5h": true,
}

// sessionSecrets are the literal values no pattern can tell from text, such as
// a proxy login's name; longest first, so a secret that holds another is
// removed whole. A value stays for the life of the process: a client
// connection of an ended session writes it after the session, and a connection
// kept over a stop writes it in the next one.
var (
	sessionSecretsMu sync.Mutex
	sessionSecrets   atomic.Pointer[[]string]
)

// AddSessionSecrets makes Scrub remove these whole values from now on.
func AddSessionSecrets(values ...string) {
	sessionSecretsMu.Lock()
	defer sessionSecretsMu.Unlock()
	var kept []string
	if held := sessionSecrets.Load(); held != nil {
		kept = slices.Clone(*held)
	}
	for _, value := range values {
		if value != "" && !slices.Contains(kept, value) {
			kept = append(kept, value)
		}
	}
	slices.SortFunc(kept, func(a, b string) int { return len(b) - len(a) })
	sessionSecrets.Store(&kept)
}

// ForgetSessionSecretsForTest empties the registry, which production never does.
func ForgetSessionSecretsForTest() {
	sessionSecretsMu.Lock()
	defer sessionSecretsMu.Unlock()
	sessionSecrets.Store(nil)
}

// Scrub removes credentials from a line: whole share links, the userinfo,
// path, query and fragment of any other URL, values of credential-named
// fields, UUIDs, runs that look like key material or tokens, and the session's
// literal secrets. Scrubbing a scrubbed line changes nothing.
func Scrub(s string) string {
	s = quotedURLPattern.ReplaceAllStringFunc(s, func(quoted string) string {
		return `"` + scrubURL(quoted[1:len(quoted)-1]) + `"`
	})
	s = urlPattern.ReplaceAllStringFunc(s, scrubURL)
	s = secretAssignPattern.ReplaceAllString(s, "${1}${2}"+redacted)
	s = secretQuotedPattern.ReplaceAllString(s, "${1}${2}"+redacted)
	s = secretQuotedKeyPattern.ReplaceAllString(s, `"${1}${2}`+redacted)
	s = vlessEncryptionPattern.ReplaceAllString(s, redacted)
	s = uuidPattern.ReplaceAllString(s, redacted)
	s = tokenPattern.ReplaceAllStringFunc(s, func(run string) string {
		if looksLikeKeyMaterial(strings.TrimRight(run, "=")) {
			return redacted
		}
		return run
	})
	return scrubSessionSecrets(s)
}

func scrubSessionSecrets(s string) string {
	secrets := sessionSecrets.Load()
	if secrets == nil || len(*secrets) == 0 {
		return s
	}
	var out strings.Builder
	start, copied := 0, 0
	for _, span := range append(scrubbedSyntax.FindAllStringIndex(s, -1), []int{len(s), len(s)}) {
		for i := start; i < span[0]; i++ {
			for _, secret := range *secrets {
				end := i + len(secret)
				if end > span[0] || s[i:end] != secret {
					continue
				}
				before, _ := utf8.DecodeLastRuneInString(s[:i])
				after, _ := utf8.DecodeRuneInString(s[end:])
				if unicode.IsLetter(before) || unicode.IsDigit(before) || unicode.IsLetter(after) || unicode.IsDigit(after) {
					continue
				}
				out.WriteString(s[copied:i])
				out.WriteString(redacted)
				copied = end
				i = end - 1
				break
			}
		}
		start = span[1]
	}
	if copied == 0 {
		return s
	}
	out.WriteString(s[copied:])
	return out.String()
}

// WithoutURL drops the URL a url.Parse error quotes: for a share link, that
// URL is the credential.
func WithoutURL(err error) error {
	var parseErr *url.Error
	if errors.As(err, &parseErr) {
		return fmt.Errorf("%s: %w", parseErr.Op, parseErr.Err)
	}
	return err
}

func scrubURL(u string) string {
	i := strings.Index(u, "://")
	scheme, rest := u[:i], u[i+3:]
	if shareLinkSchemes[strings.ToLower(scheme)] {
		return scheme + "://" + redacted
	}
	// The userinfo runs to the last '@' before the query: a base64 one may
	// hold a '/'. sharelink.Split reads a link the same way.
	userinfo := ""
	head, _, _ := strings.Cut(rest, "?")
	head, _, _ = strings.Cut(head, "#")
	if at := strings.LastIndex(head, "@"); at >= 0 {
		userinfo, rest = redacted+"@", rest[at+1:]
	}
	authority, tail := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	authority = userinfo + authority
	if tail != "" && tail != "/" {
		tail = tail[:1] + redacted
	}
	return scheme + "://" + authority + tail
}

// Hex of that length is a key or a digest; anything else must mix upper case,
// lower case and digits, which a path or an identifier rarely does.
func looksLikeKeyMaterial(run string) bool {
	var upper, lower, digit, nonHex bool
	for _, r := range run {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
			nonHex = nonHex || r > 'F'
		case r >= 'a' && r <= 'z':
			lower = true
			nonHex = nonHex || r > 'f'
		case r >= '0' && r <= '9':
			digit = true
		default:
			nonHex = true
		}
	}
	if !nonHex && !(upper && lower) {
		return true
	}
	return upper && lower && digit
}
