// Package documentlink reads and writes stored outbound documents without loading either engine.
package documentlink

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	Mihomo = "mihomo"
	Xray   = "xray"

	MaxSize     = 64 << 10
	maxHops     = 16
	maxDepth    = 32
	maxExponent = 324
)

var errDocument = errors.New("invalid outbound document")

type Document struct {
	Scheme    string
	Name      string
	Outbounds []map[string]any
}

// Scheme identifies a document scheme independently of its payload's validity.
func Scheme(link string) string {
	prefix, _, ok := strings.Cut(link, "://")
	if !ok {
		return ""
	}
	switch {
	case strings.EqualFold(prefix, Mihomo):
		return Mihomo
	case strings.EqualFold(prefix, Xray):
		return Xray
	}
	return ""
}

func Encode(scheme, name string, payload []byte) (string, error) {
	if (scheme != Mihomo && scheme != Xray) || !utf8.ValidString(name) {
		return "", errDocument
	}
	name = strings.Map(func(r rune) rune {
		if forbiddenInName(r) {
			return -1
		}
		return r
	}, name)
	if len(name) > MaxSize {
		return "", errDocument
	}
	outbounds, err := readOutbounds(scheme, payload)
	if err != nil {
		return "", err
	}
	raw, fragment, err := canonicalParts(Document{Scheme: scheme, Name: name, Outbounds: outbounds})
	if err != nil {
		return "", err
	}
	return scheme + "://" + base64.RawURLEncoding.EncodeToString([]byte(raw)) + fragment, nil
}

func Parse(link string) (Document, error) {
	if len(link) > MaxSize {
		return Document{}, errDocument
	}
	scheme := Scheme(link)
	if scheme == "" {
		return Document{}, errDocument
	}
	payload, fragment, _ := strings.Cut(link[len(scheme)+3:], "#")
	if strings.ContainsAny(payload, "\r\n") { // The base64 decoder ignores these even in strict mode.
		return Document{}, errDocument
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil {
		return Document{}, errDocument
	}
	name, err := decodeName(fragment)
	if err != nil {
		return Document{}, err
	}
	outbounds, err := readOutbounds(scheme, raw)
	if err != nil {
		return Document{}, err
	}
	doc := Document{Scheme: scheme, Name: name, Outbounds: outbounds}
	if _, _, err := canonicalParts(doc); err != nil {
		return Document{}, err
	}
	return doc, nil
}

func canonicalParts(doc Document) (payload, fragment string, err error) {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc.Outbounds); err != nil {
		return "", "", errDocument
	}
	payload = controlEscapes.Replace(strings.TrimSuffix(raw.String(), "\n"))
	fragment = encodeName(doc.Name)
	if len(doc.Scheme)+3+base64.RawURLEncoding.EncodedLen(len(payload))+len(fragment) > MaxSize {
		return "", "", errDocument
	}
	return payload, fragment, nil
}

var controlEscapes = func() *strings.Replacer {
	// Consume escaped backslashes before looking for a control escape.
	pairs := []string{`\\`, `\\`}
	for r := rune(0); r <= 0x9f; r++ {
		if unicode.IsControl(r) {
			encoded, _ := json.Marshal(string(r))
			pairs = append(pairs, string(encoded[1:len(encoded)-1]), fmt.Sprintf(`\u%04X`, r))
		}
	}
	return strings.NewReplacer(pairs...)
}()

func readOutbounds(scheme string, payload []byte) ([]map[string]any, error) {
	d := jsontext.NewDecoder(bytes.NewReader(payload))
	if tok, err := d.ReadToken(); err != nil || tok.Kind() != '[' {
		return nil, errDocument
	}
	var outbounds []map[string]any
	for d.PeekKind() != ']' {
		if len(outbounds) == maxHops || d.PeekKind() != '{' {
			return nil, errDocument
		}
		value, err := readValue(d, scheme, 1)
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, value.(map[string]any))
	}
	_, err := d.ReadToken()
	if err != nil || len(outbounds) == 0 {
		return nil, errDocument
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return nil, errDocument
	}
	return outbounds, nil
}

func readValue(d *jsontext.Decoder, scheme string, depth int) (any, error) {
	tok, err := d.ReadToken()
	if err != nil {
		return nil, errDocument
	}
	kind := tok.Kind()
	if (kind == '{' || kind == '[') && depth == maxDepth {
		return nil, errDocument
	}
	switch kind {
	case '{':
		obj := make(map[string]any)
		seen := make(map[string]struct{})
		for d.PeekKind() != '}' {
			key, err := d.ReadToken()
			if err != nil || key.Kind() != '"' {
				return nil, errDocument
			}
			name := key.String()
			folded := foldKey(scheme, name)
			if _, duplicate := seen[folded]; duplicate || folded == "dialer-proxy" || folded == "dialerproxy" || strings.ContainsFunc(name, unicode.IsControl) {
				return nil, errDocument
			}
			seen[folded] = struct{}{}
			value, err := readValue(d, scheme, depth+1)
			if err != nil {
				return nil, err
			}
			if depth == 1 && (scheme == Mihomo && folded == "name" || scheme == Xray && folded == "tag") {
				continue
			}
			obj[name] = value
		}
		_, err := d.ReadToken()
		if err != nil {
			return nil, errDocument
		}
		return obj, nil
	case '[':
		arr := []any{}
		for d.PeekKind() != ']' {
			value, err := readValue(d, scheme, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, value)
		}
		_, err := d.ReadToken()
		if err != nil {
			return nil, errDocument
		}
		return arr, nil
	case '"':
		return tok.String(), nil
	case '0':
		s := tok.String()
		n, err := decimal(s)
		// Mihomo's weak decoder formats a float differently from an integer.
		if err == nil && scheme == Mihomo && strings.ContainsAny(s, ".eE") && !strings.Contains(n.String(), ".") {
			n += ".0"
		}
		return n, err
	case 't', 'f':
		return tok.Bool(), nil
	case 'n':
		return nil, nil
	}
	return nil, errDocument
}

// Field looks up a lowercase option key in a parsed object.
func (d Document) Field(object map[string]any, key string) any {
	if value, ok := object[key]; ok {
		return value
	}
	for name, value := range object {
		if foldKey(d.Scheme, name) == key {
			return value
		}
	}
	return nil
}

// Only long s and the Kelvin sign fold to ASCII from outside it.
func foldKey(scheme, s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case r == 'ſ':
			return 's'
		case r == 'K':
			return 'k'
		case scheme == Mihomo && r == '_':
			return '-'
		}
		return r
	}, s)
}

// Normalize the exact decimal spelling without rounding an integer through float64.
func decimal(s string) (json.Number, error) {
	digits, negative := strings.CutPrefix(s, "-")
	var exponent int
	if i := strings.IndexAny(digits, "eE"); i >= 0 {
		n, err := strconv.Atoi(digits[i+1:])
		if err != nil || n < -maxExponent || n > maxExponent {
			return "", errDocument
		}
		digits, exponent = digits[:i], n
	}
	whole, fractional, _ := strings.Cut(digits, ".")
	digits = strings.TrimLeft(whole+fractional, "0")
	if digits == "" {
		return "0", nil
	}
	if f, err := strconv.ParseFloat(s, 64); err != nil || f == 0 {
		return "", errDocument
	}
	point := len(digits) + exponent - len(fractional)
	digits = strings.TrimRight(digits, "0")
	switch {
	case point <= 0:
		digits = "0." + strings.Repeat("0", -point) + digits
	case point >= len(digits):
		digits += strings.Repeat("0", point-len(digits))
	default:
		digits = digits[:point] + "." + digits[point:]
	}
	if negative {
		digits = "-" + digits
	}
	return json.Number(digits), nil
}

func forbiddenInName(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
}

func unreserved(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.ContainsRune("-_.!~*'()", rune(b))
}

func encodeName(name string) string {
	if name == "" {
		return ""
	}
	const hex = "0123456789ABCDEF"
	var out strings.Builder
	out.WriteByte('#')
	for i := range len(name) {
		b := name[i]
		if unreserved(b) {
			out.WriteByte(b)
		} else {
			out.WriteByte('%')
			out.WriteByte(hex[b>>4])
			out.WriteByte(hex[b&15])
		}
	}
	return out.String()
}

func decodeName(fragment string) (string, error) {
	for i := 0; i < len(fragment); i++ {
		if fragment[i] == '%' && i+2 < len(fragment) {
			i += 2
		} else if !unreserved(fragment[i]) {
			return "", errDocument
		}
	}
	name, err := url.PathUnescape(fragment)
	if err != nil || !utf8.ValidString(name) || strings.ContainsFunc(name, forbiddenInName) {
		return "", errDocument
	}
	return name, nil
}
