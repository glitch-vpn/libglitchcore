package mihomoconfig

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
)

func parseShareLink(link, protocol string) (*url.URL, error) {
	u, err := sharelink.ParseURL(link, protocol)
	if err != nil {
		return nil, linkverdict.Wrap(linkverdict.Malformed, "malformed share link", err)
	}
	if u.Hostname() == "" {
		return nil, linkverdict.New(linkverdict.Malformed, "missing server host")
	}
	return u, nil
}

// portOrDefault reads the link's port; a link that names none means 443.
func portOrDefault(u *url.URL) (int, error) {
	s := u.Port()
	if s == "" {
		return 443, nil
	}
	return linkPort(s)
}

func linkPort(port string) (int, error) {
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return 0, linkverdict.New(linkverdict.Invalid, "invalid port: expected a number from 1 to 65535")
	}
	return n, nil
}

func flagSet(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true":
		return true
	}
	return false
}

// applyCertChecks maps the certificate options a TLS link may carry: skip
// verification, a pinned certificate hash (pcs in v2rayN, hpkp in mihomo's
// converter), the name to verify the certificate against, and ECH.
func applyCertChecks(p map[string]any, q url.Values) error {
	if sharelink.SkipsVerification(q) {
		p["skip-cert-verify"] = true
	}
	pin := q.Get("pcs")
	if pin == "" {
		pin = q.Get("hpkp")
	}
	if pin = strings.TrimSpace(pin); pin != "" {
		if strings.Contains(pin, ",") {
			return linkverdict.New(linkverdict.Unsupported, "more than one pinned certificate is not supported")
		}
		p["fingerprint"] = hexPin(pin)
	}
	if name := strings.TrimSpace(q.Get("vcn")); name != "" {
		if strings.Contains(name, ",") {
			return linkverdict.New(linkverdict.Unsupported, "more than one certificate name to verify is not supported")
		}
		p["name-cert-verify"] = name
	}
	ech, err := echOptions(q.Get("ech"))
	if err != nil {
		return err
	}
	if ech != nil {
		p["ech-opts"] = ech
	}
	return nil
}

// hexPin writes a certificate's SHA-256 the way the engine reads it, from the
// base64 of older panels or the separators of Hysteria's own client.
func hexPin(pin string) string {
	if sum, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(pin, " ", "+")); err == nil && len(sum) == sha256.Size {
		return hex.EncodeToString(sum)
	}
	return strings.NewReplacer(":", "", "-", "").Replace(pin)
}

// echOptions takes ech as a switch (Hiddify) or as a base64 ECHConfigList
// (v2rayN, xray). xray's other form, a domain and a DNS server to query,
// has no mihomo equivalent.
func echOptions(v string) (map[string]any, error) {
	// A query left unescaped turns the plus sign of a list into a space.
	v = strings.ReplaceAll(strings.TrimSpace(v), " ", "+")
	switch strings.ToLower(v) {
	case "", "0", "false", "none":
		return nil, nil
	case "1", "true":
		return map[string]any{"enable": true}, nil
	}
	if strings.Contains(v, "://") {
		return nil, linkverdict.New(linkverdict.Unsupported, "mihomo cannot ask the link's DNS server for an ECH key")
	}
	if !sharelink.IsECHConfigList(v) {
		return nil, linkverdict.New(linkverdict.Invalid, "expected a base64 ECHConfigList for ECH")
	}
	return map[string]any{"enable": true, "config": v}, nil
}

// Only plain TLS: a link asking for REALITY or no TLS at all names a
// security layer the protocol's mihomo outbound does not have.
func requireTLSSecurity(q url.Values) error {
	switch s := strings.ToLower(strings.TrimSpace(q.Get("security"))); s {
	case "", "tls":
		return nil
	default:
		return linkverdict.New(linkverdict.Unsupported, "only TLS security is supported for this protocol")
	}
}
