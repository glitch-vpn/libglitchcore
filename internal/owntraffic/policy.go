package owntraffic

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
)

const (
	Version        = 1
	MaxPolicyBytes = 256 << 10
	MaxCandidates  = 3
)

type Kind string

const (
	PhysicalDirect Kind = "physicalDirect"
	ExternalProxy  Kind = "externalProxy"
	Server         Kind = "server"
	UnavailableWay Kind = "unavailable"
)

type Policy struct {
	Version int `json:"version"`
	// Revisions increase for the lifetime of the broker. After app restart,
	// read status and advance past the installed revision before changing policy.
	// A rejected EngineStart seed leaves the installed policy in force and VPN startup proceeds.
	Revision      uint64      `json:"revision"`
	Scope         string      `json:"scope"`
	Kind          Kind        `json:"kind"`
	InitialDirect bool        `json:"initialDirect,omitempty"`
	LocalHost     string      `json:"localHost,omitempty"`
	SystemDNS     bool        `json:"systemDNS,omitempty"`
	DNS           *DNS        `json:"dns,omitempty"`
	Proxy         string      `json:"proxy,omitempty"`
	Candidates    []Candidate `json:"candidates,omitempty"`
	Reason        Failure     `json:"reason,omitempty"`
}

type Candidate struct {
	Engine       string `json:"engine"`
	Link         string `json:"link"`
	BootstrapDNS *DNS   `json:"bootstrapDNS,omitempty"`
}

func (p Policy) Clone() Policy {
	if p.DNS != nil {
		dns := *p.DNS
		p.DNS = &dns
	}
	p.Candidates = slices.Clone(p.Candidates)
	for i, candidate := range p.Candidates {
		if candidate.BootstrapDNS != nil {
			dns := *candidate.BootstrapDNS
			p.Candidates[i].BootstrapDNS = &dns
		}
	}
	return p
}

// DecodeStrict also refuses duplicate fields, including case aliases accepted by encoding/json.
func DecodeStrict(data []byte, dst any) error {
	if len(data) > MaxPolicyBytes {
		return InvalidPolicy
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if !uniqueJSON(d, 0) {
		return InvalidPolicy
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return InvalidPolicy
	}
	return nil
}

func uniqueJSON(d *json.Decoder, depth int) bool {
	if depth > 12 {
		return false
	}
	t, err := d.Token()
	if err != nil {
		return false
	}
	switch t {
	case json.Delim('{'):
		keys := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return false
			}
			name := key.(string)
			k := strings.ToLower(name)
			if strings.ContainsFunc(name, func(r rune) bool { return r > 127 }) || keys[k] || !uniqueJSON(d, depth+1) {
				return false
			}
			keys[k] = true
		}
	case json.Delim('['):
		for d.More() {
			if !uniqueJSON(d, depth+1) {
				return false
			}
		}
	default:
		return true
	}
	_, err = d.Token()
	return err == nil
}

func DecodePolicy(data []byte) (Policy, error) {
	var p Policy
	if err := DecodeStrict(data, &p); err != nil {
		return Policy{}, err
	}
	return p, p.Validate()
}

func (p Policy) Validate() error {
	if p.Version != Version || p.Revision == 0 || p.Revision > (1<<53)-1 ||
		p.Scope == "" || len(p.Scope) > 128 || strings.ContainsFunc(p.Scope, func(r rune) bool {
		return r != '_' && r != '-' && r != ':' && r != '.' && (r < '0' || r > '9') &&
			(r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	}) {
		return InvalidPolicy
	}
	if (p.SystemDNS && p.DNS != nil) || (p.DNS != nil && !p.DNS.valid()) ||
		(p.Kind != PhysicalDirect && (p.InitialDirect || p.LocalHost != "")) ||
		(p.LocalHost != "" && (p.InitialDirect || !validHost(p.LocalHost))) ||
		(p.Kind != ExternalProxy && p.Proxy != "") || (p.Kind != Server && len(p.Candidates) != 0) ||
		(p.Kind != UnavailableWay && p.Reason != "") {
		return InvalidPolicy
	}
	switch p.Kind {
	case PhysicalDirect:
		return nil
	case ExternalProxy:
		proxy, err := proxylink.Parse(p.Proxy)
		if err != nil || !validHost(proxy.Host) {
			return InvalidPolicy
		}
	case Server:
		if len(p.Candidates) == 0 || len(p.Candidates) > MaxCandidates {
			return InvalidPolicy
		}
		for _, c := range p.Candidates {
			if (c.Engine != "xray" && c.Engine != "mihomo") || c.Link == "" ||
				(c.BootstrapDNS != nil && !c.BootstrapDNS.valid()) {
				return InvalidPolicy
			}
		}
	case UnavailableWay:
		switch p.Reason {
		case MissingSelection, Offline, NoEligibleRoute, Unsupported, Unavailable, BootstrapRefused:
			return nil
		}
		return InvalidPolicy
	default:
		return InvalidPolicy
	}
	return nil
}

// BootstrapResolver selects the first-hop resolver. A nil resolver with no error means physical System DNS.
func (p Policy) BootstrapResolver(c Candidate) (*DNS, error) {
	if p.DNS != nil && p.DNS.eligible(true) {
		return p.DNS, nil
	}
	if c.BootstrapDNS != nil && c.BootstrapDNS.eligible(false) {
		return c.BootstrapDNS, nil
	}
	if p.SystemDNS {
		return nil, nil
	}
	return nil, BootstrapRefused
}

func validHost(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Zone() == ""
	}
	return normalizeName(s) != ""
}

func normalizeName(s string) string {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) == 0 || len(s) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return ""
			}
		}
	}
	return s
}

func splitAddress(address string) (string, uint16, bool) {
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	return host, uint16(n), err == nil && portErr == nil && n != 0 && validHost(host)
}
