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
	raw   string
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
// checkMask can additionally check an engine's typed finalmask configuration.
func ParseExtra(raw string, checkMask func([]byte) error) (json.RawMessage, Object, error) {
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
	value, err := readValue(dec, raw)
	if err != nil {
		return nil, nil, errors.New("invalid xhttp extra JSON")
	}
	var fields Object
	if !readNullable(value, &fields) {
		return nil, nil, errDownload
	}
	download, err := inspectExtra(fields, checkMask)
	if err != nil {
		return nil, nil, err
	}
	if download != nil {
		if err := ValidateEndpoint(download.address, download.port, download.network, download.method); err != nil {
			return nil, nil, err
		}
		if err := download.validateEnvironment(checkMask); err != nil {
			return nil, nil, err
		}
	}
	return json.RawMessage(raw), fields, nil
}

func readValue(dec *json.Decoder, raw string) (any, error) {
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
			start := dec.InputOffset()
			value, err := readValue(dec, raw)
			if err != nil {
				return nil, err
			}
			field := Field{Name: key.(string), Value: value}
			if strings.EqualFold(field.Name, "finalmask") {
				_, field.raw, _ = strings.Cut(raw[start:dec.InputOffset()], ":")
			}
			obj = append(obj, field)
		}
		_, err = dec.Token()
		return obj, err
	case json.Delim('['):
		items := []any{}
		for dec.More() {
			value, err := readValue(dec, raw)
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
	finalMask        Object
	xhttp, splithttp *transportSettings
}

type transportSettings struct {
	download *downloadSettings
	extra    any
	hasExtra bool
}

func inspectExtra(fields Object, checkMask func([]byte) error) (*downloadSettings, error) {
	var transport transportSettings
	err := transport.read(fields, checkMask)
	return transport.download, err
}

func (s *transportSettings) read(fields Object, checkMask func([]byte) error) error {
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
				if err := s.download.read(obj, checkMask); err != nil {
					return err
				}
			}
		case "extra":
			s.extra, s.hasExtra = field.Value, true
		}
	}
	return nil
}

func (d *downloadSettings) read(fields Object, checkMask func([]byte) error) error {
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
		case "finalmask":
			var mask Object
			if !readNullable(value, &mask) || (checkMask != nil && checkMask([]byte(field.raw)) != nil) {
				return errDownload
			}
			if mask == nil {
				d.finalMask = nil
			} else {
				d.finalMask = append(d.finalMask, mask...)
			}
		case "xhttpsettings":
			if err := readTransport(value, &d.xhttp, checkMask); err != nil {
				return err
			}
		case "splithttpsettings":
			if err := readTransport(value, &d.splithttp, checkMask); err != nil {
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

func readTransport(value any, out **transportSettings, checkMask func([]byte) error) error {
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
	return (*out).read(obj, checkMask)
}

type udpMask struct {
	kind     string
	settings Object
}

func (d *downloadSettings) validateEnvironment(checkMask func([]byte) error) error {
	var masks []udpMask
	for _, field := range d.finalMask {
		if FoldName(field.Name) != "udp" {
			continue
		}
		var udp []any
		if !readNullable(field.Value, &udp) {
			return errDownload
		}
		if len(udp) == 0 {
			masks = nil
			continue
		}
		// encoding/json reuses struct elements when a repeated array overwrites a slice.
		masks = slices.Grow(masks, len(udp)-min(len(udp), len(masks)))[:len(udp)]
		for i, value := range udp {
			var mask Object
			if !readNullable(value, &mask) {
				return errDownload
			}
			for _, field := range mask {
				switch FoldName(field.Name) {
				case "type":
					if field.Value != nil && !readNullable(field.Value, &masks[i].kind) {
						return errDownload
					}
				case "settings":
					masks[i].settings, _ = field.Value.(Object)
				}
			}
		}
	}
	for _, mask := range masks {
		if !strings.EqualFold(mask.kind, "udphop") {
			continue
		}
		for _, field := range mask.settings {
			if FoldName(field.Name) != "remoteports" {
				continue
			}
			ports, _ := field.Value.(string)
			for port := range strings.SplitSeq(ports, ",") {
				if strings.HasPrefix(strings.TrimSpace(port), "env:") {
					return errors.New("xhttp UDP hop remotePorts does not support environment references")
				}
			}
		}
	}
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
		download, err = inspectExtra(obj, checkMask)
		if err != nil {
			return err
		}
	}
	if download != nil {
		return download.validateEnvironment(checkMask)
	}
	return nil
}
