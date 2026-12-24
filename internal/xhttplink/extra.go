// Package xhttplink decodes and checks xhttp share-link extras without linking an engine.
package xhttplink

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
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
func ParseExtra(raw string) (json.RawMessage, Object, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil, nil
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
	return json.RawMessage(raw), fields, nil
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
