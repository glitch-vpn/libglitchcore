package mihomoconfig

import (
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
)

// anytlsProxy reads anytls://password@host:port, the scheme anytls-go
// documents, plus the TLS keys v2rayN and Hiddify add. The whole userinfo is
// the password, as v2rayN and Hiddify read it; mihomo's converter alone drops
// what precedes a colon.
func anytlsProxy(link, name string) (map[string]any, error) {
	u, err := parseShareLink(link, "anytls")
	if err != nil {
		return nil, err
	}
	port, err := portOrDefault(u)
	if err != nil {
		return nil, err
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if rest, ok := u.User.Password(); ok {
			password += ":" + rest
		}
	}
	if password == "" {
		return nil, linkverdict.New(linkverdict.Malformed, "Missing AnyTLS password.")
	}

	q := sharelink.ParseQuery(u.RawQuery)
	if err := requireTLSSecurity(q); err != nil {
		return nil, err
	}
	switch network := strings.ToLower(strings.TrimSpace(q.Get("type"))); network {
	case "", "tcp", "raw":
	default:
		return nil, linkverdict.New(linkverdict.Unsupported, "Unsupported AnyTLS transport.")
	}

	p := map[string]any{
		"name":     name,
		"type":     "anytls",
		"server":   u.Hostname(),
		"port":     port,
		"password": password,
		"udp":      true,
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	if sni != "" {
		p["sni"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		p["client-fingerprint"] = fp
	}
	if alpn := splitCSV(q.Get("alpn")); len(alpn) > 0 {
		p["alpn"] = alpn
	}
	if err := applyCertChecks(p, q); err != nil {
		return nil, err
	}
	return p, nil
}
