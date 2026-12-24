// Package xhttplink decodes and checks xhttp share-link extras without linking an engine.
package xhttplink

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type Field struct {
	Name  string
	Value any
}

// Object retains member order so an overwritten environment reference is still checked.
type Object []Field

func (o Object) MarshalJSON() ([]byte, error) {
	out := []byte{'{'}
	for i, field := range o {
		if i > 0 {
			out = append(out, ',')
		}
		name, err := json.Marshal(field.Name)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(field.Value)
		if err != nil {
			return nil, err
		}
		out = append(append(append(out, name...), ':'), value...)
	}
	return append(out, '}'), nil
}

// FoldName matches encoding/json's case-insensitive struct field matching.
func FoldName(s string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}
			r = next
		}
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		return r
	}, s)
}

// ParseExtra returns the normalized JSON for xray and the decoded fields for mihomo.
// It reads extra, and sit and sil beside it, with the session settings under
// their current names.
func ParseExtra(q url.Values) (json.RawMessage, Object, error) {
	raw := strings.TrimSpace(q.Get("extra"))
	if raw == "" {
		fields, named := nameSessionID(nil, q)
		if !named {
			return nil, nil, nil
		}
		extra, err := json.Marshal(fields)
		return extra, fields, err
	}
	if !json.Valid([]byte(raw)) {
		decoded, err := url.QueryUnescape(raw)
		if err != nil || !json.Valid([]byte(decoded)) {
			return nil, nil, errors.New("invalid xhttp extra JSON")
		}
		raw = decoded
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	value, err := readValue(dec)
	if err != nil {
		return nil, nil, errors.New("invalid xhttp extra JSON")
	}
	var fields Object
	if !readNullable(value, &fields) {
		return nil, nil, errDownload
	}
	download, err := inspectExtra(fields)
	if err != nil {
		return nil, nil, err
	}
	if download != nil {
		if err := ValidateEndpoint(download.address, download.port, download.network, download.method); err != nil {
			return nil, nil, err
		}
		if err := download.validateEnvironment(); err != nil {
			return nil, nil, err
		}
	}
	fields, renamed := renameSession(fields, false)
	fields, named := nameSessionID(fields, q)
	if !renamed && !named {
		return json.RawMessage(raw), fields, nil
	}
	extra, err := json.Marshal(fields)
	return extra, fields, err
}

func readValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		obj := Object{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			value, err := readValue(dec)
			if err != nil {
				return nil, err
			}
			obj = append(obj, Field{Name: key.(string), Value: value})
		}
		_, err = dec.Token()
		return obj, err
	case json.Delim('['):
		items := []any{}
		for dec.More() {
			value, err := readValue(dec)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		_, err = dec.Token()
		return items, err
	}
	return tok, nil
}

// renameSession gives a transport's session placement and key their current
// names, in its download too. An older name the current one already answers,
// or whose value changes nothing or fits no engine, is left out. So is one that
// an extra beside it overrides.
func renameSession(fields Object, overridden bool) (Object, bool) {
	fields, changed := renameSetting(fields, "sessionIDPlacement", "sessionPlacement", func(value string) bool {
		return !overridden && (value == "query" || value == "header" || value == "cookie")
	})
	placement, _ := lastValue(fields, "sessionIDPlacement").(string)
	fields, renamed := renameSetting(fields, "sessionIDKey", "sessionKey", func(value string) bool {
		return !overridden && value != "" && placement != "" && placement != "path"
	})
	changed = changed || renamed
	for i := range fields {
		download, ok := fields[i].Value.(Object)
		if !ok || FoldName(fields[i].Name) != "downloadsettings" {
			continue
		}
		for j := range download {
			switch FoldName(download[j].Name) {
			case "xhttpsettings", "splithttpsettings":
			default:
				continue
			}
			settings, ok := download[j].Value.(Object)
			if !ok {
				continue
			}
			settings, renamed := renameSession(settings, hasField(settings, "extra"))
			changed = changed || renamed
			for k := range settings {
				extra, ok := settings[k].Value.(Object)
				if ok && FoldName(settings[k].Name) == "extra" {
					settings[k].Value, renamed = renameSession(extra, false)
					changed = changed || renamed
				}
			}
			download[j].Value = settings
		}
	}
	return fields, changed
}

func renameSetting(fields Object, name, older string, usable func(string) bool) (Object, bool) {
	if !hasField(fields, older) {
		return fields, false
	}
	value, _ := lastValue(fields, older).(string)
	fields = withoutField(fields, older)
	if current := lastValue(fields, name); (current == nil || current == "") && usable(value) {
		fields = append(withoutField(fields, name), Field{Name: name, Value: value})
	}
	return fields, true
}

// nameSessionID gives sit and sil, in an extra or beside it, the names of the
// session ID's table and length. Only the client reads the two, so a pair no ID
// can be made of is left out.
func nameSessionID(fields Object, q url.Values) (Object, bool) {
	read := func(name, older string) (value any, isOlder bool) {
		if value = lastValue(fields, name); value != nil && value != "" {
			return value, false
		}
		if value = lastValue(fields, older); value != nil && value != "" {
			return value, true
		}
		value = strings.TrimSpace(q.Get(older))
		return value, value != ""
	}
	table, olderTable := read("sessionIDTable", "sit")
	length, olderLength := read("sessionIDLength", "sil")
	changed := hasField(fields, "sit") || hasField(fields, "sil")
	fields = withoutField(withoutField(fields, "sit"), "sil")
	if !olderTable && !olderLength || olderTable && isSize(table) || !makesSessionIDs(table, length) {
		return fields, changed
	}
	if olderTable {
		fields = append(withoutField(fields, "sessionIDTable"), Field{Name: "sessionIDTable", Value: table})
	}
	if olderLength {
		fields = append(withoutField(fields, "sessionIDLength"), Field{Name: "sessionIDLength", Value: length})
	}
	return fields, true
}

// isSize reports whether a sit counts the table's characters, as INCY writes
// it, instead of naming them.
func isSize(table any) bool {
	text, _ := table.(string)
	n, err := strconv.Atoi(text)
	return err == nil && n < 0x80
}

// sessionIDTables has the sizes of the tables both engines know by name.
var sessionIDTables = map[string]int{
	"ALPHABET": 26, "Alphabet": 52, "BASE36": 36, "Base62": 62, "HEX": 16,
	"alphabet": 26, "base36": 36, "hex": 16, "number": 10,
}

// makesSessionIDs follows both engines' check of a table and a length: at
// least 2^31 IDs, of ASCII characters. It leaves uuid out: mihomo reads it as a
// name and Xray as four letters.
func makesSessionIDs(table, length any) bool {
	characters, ok := table.(string)
	if !ok || characters == "" || characters == "uuid" ||
		strings.ContainsFunc(characters, func(r rune) bool { return r >= 0x80 }) {
		return false
	}
	var text string
	switch length := length.(type) {
	case string:
		text = length
	case json.Number:
		text = length.String()
	}
	first, last, ranged := strings.Cut(text, "-")
	if !ranged {
		last = first
	}
	from, err := strconv.Atoi(first)
	to, err2 := strconv.Atoi(last)
	if err != nil || err2 != nil || from < 1 || to < from || to > 1024 {
		return false
	}
	size := len(characters)
	if known := sessionIDTables[characters]; known != 0 {
		size = known
	}
	ids, sum := 1.0, 0.0
	for n := 1; n <= to && sum < 2<<30; n++ {
		if ids *= float64(size); n >= from {
			sum += ids
		}
	}
	return sum >= 2<<30
}

func hasField(fields Object, name string) bool {
	folded := FoldName(name)
	return slices.ContainsFunc(fields, func(f Field) bool { return FoldName(f.Name) == folded })
}

// lastValue is the value encoding/json keeps of a repeated member.
func lastValue(fields Object, name string) any {
	folded := FoldName(name)
	for _, field := range slices.Backward(fields) {
		if FoldName(field.Name) == folded {
			return field.Value
		}
	}
	return nil
}

func withoutField(fields Object, name string) Object {
	folded := FoldName(name)
	return slices.DeleteFunc(fields, func(f Field) bool { return FoldName(f.Name) == folded })
}

var errDownload = errors.New("invalid xhttp download settings")

func NormalizeAddress(address string) (string, error) {
	if strings.HasPrefix(address, "env:") {
		return "", errors.New("xhttp download settings address does not support environment references")
	}
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		address = address[1 : len(address)-1]
	}
	address = strings.TrimSpace(address)
	if ip := net.ParseIP(address); ip != nil {
		address = ip.String()
	}
	return address, nil
}

func ValidateEndpoint(address string, port uint16, network, method *string) error {
	if address == "" {
		return errors.New("xhttp download settings require an address")
	}
	if port == 0 {
		return errors.New("xhttp download settings require a port")
	}
	if method != nil {
		network = method
	}
	if network != nil {
		switch strings.ToLower(*network) {
		case "xhttp", "splithttp":
			return nil
		}
	}
	return errors.New("xhttp download settings require an xhttp transport")
}

type downloadSettings struct {
	address          string
	port             uint16
	network, method  *string
	xhttp, splithttp *transportSettings
}

type transportSettings struct {
	download *downloadSettings
	extra    any
	hasExtra bool
}

func inspectExtra(fields Object) (*downloadSettings, error) {
	var transport transportSettings
	err := transport.read(fields)
	return transport.download, err
}

func (s *transportSettings) read(fields Object) error {
	for _, field := range fields {
		switch FoldName(field.Name) {
		case "downloadsettings":
			obj, ok := field.Value.(Object)
			if field.Value == nil {
				s.download = nil
			} else if !ok {
				return errDownload
			} else {
				if s.download == nil {
					s.download = &downloadSettings{}
				}
				if err := s.download.read(obj); err != nil {
					return err
				}
			}
		case "extra":
			s.extra, s.hasExtra = field.Value, true
		}
	}
	return nil
}

func (d *downloadSettings) read(fields Object) error {
	for _, field := range fields {
		value := field.Value
		switch FoldName(field.Name) {
		case "address":
			var address string
			if !readNullable(value, &address) {
				return errDownload
			}
			var err error
			d.address, err = NormalizeAddress(address)
			if err != nil {
				return err
			}
		case "port":
			if value == nil {
				continue
			}
			n, ok := value.(json.Number)
			if !ok {
				return errDownload
			}
			p, err := strconv.ParseUint(string(n), 10, 16)
			if err != nil {
				return errDownload
			}
			d.port = uint16(p)
		case "network":
			if !readStringPointer(value, &d.network) {
				return errDownload
			}
		case "method":
			if !readStringPointer(value, &d.method) {
				return errDownload
			}
		case "xhttpsettings":
			if err := readTransport(value, &d.xhttp); err != nil {
				return err
			}
		case "splithttpsettings":
			if err := readTransport(value, &d.splithttp); err != nil {
				return err
			}
		}
	}
	return nil
}

func readNullable[T any](value any, out *T) bool {
	if value == nil {
		var zero T
		*out = zero
		return true
	}
	v, ok := value.(T)
	if ok {
		*out = v
	}
	return ok
}

func readStringPointer(value any, out **string) bool {
	var s string
	if !readNullable(value, &s) {
		return false
	}
	*out = nil
	if value != nil {
		*out = &s
	}
	return true
}

func readTransport(value any, out **transportSettings) error {
	var obj Object
	if !readNullable(value, &obj) {
		return errDownload
	}
	if obj == nil {
		*out = nil
		return nil
	}
	if *out == nil {
		*out = &transportSettings{}
	}
	return (*out).read(obj)
}

func (d *downloadSettings) validateEnvironment() error {
	next := d.xhttp
	if next == nil {
		next = d.splithttp
	}
	if next == nil {
		return nil
	}
	download := next.download
	if next.hasExtra {
		var obj Object
		if !readNullable(next.extra, &obj) {
			return errDownload
		}
		var err error
		download, err = inspectExtra(obj)
		if err != nil {
			return err
		}
	}
	if download != nil {
		return download.validateEnvironment()
	}
	return nil
}
