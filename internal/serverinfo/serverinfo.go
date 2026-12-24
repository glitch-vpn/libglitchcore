// Package serverinfo extracts server identity from share links for the
// ServerEvent payload. Parsing is lenient - a bad link still yields an entry,
// so indexes always align with the engine's link order.
package serverinfo

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
	"github.com/glitch-vpn/libglitchcore/internal/vmesslink"
)

type Server struct {
	// Position in the cleaned link list - the same order as outbound tags,
	// mihomo proxy names and pinger results.
	Index    int    `json:"index"`
	Name     string `json:"name,omitempty"` // #fragment remark, "" if none
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"` // vless | vmess | trojan | ss | hysteria2 | tuic | anytls | awg | socks | http
}

// ServerEvent payload. Selected is nil while the pick is per-connection
// (xray random/roundrobin, mihomo load-balance) or unknown.
type Selection struct {
	Engine   string   `json:"engine"`
	Strategy string   `json:"strategy,omitempty"` // "" for a single link
	Total    int      `json:"total"`
	Selected *Server  `json:"selected,omitempty"`
	Servers  []Server `json:"servers,omitempty"`
}

func (s *Selection) JSON() (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// FromLinks mirrors the engines' link cleaning (trim, drop empties).
func FromLinks(links []string) []Server {
	out := make([]Server, 0, len(links))
	for _, l := range links {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		out = append(out, FromLink(l, len(out)))
	}
	return out
}

// FromLink never fails: unparseable fields stay zero.
func FromLink(link string, idx int) Server {
	link = strings.TrimSpace(link)
	s := Server{Index: idx}

	if awgconfig.IsLink(link) {
		s.Protocol = "awg"
		s.Name = awgconfig.LinkName(link)
		if ini, err := awgconfig.NormalizeToINI(link); err == nil {
			s.Host, s.Port = awgconfig.EndpointHostPort(ini)
		}
		return s
	}

	if vmesslink.IsLink(link) {
		l, _ := vmesslink.Parse(link)
		s.Protocol, s.Name, s.Host, s.Port = "vmess", l.Name, l.Host, l.Port
		return s
	}

	if proxylink.IsLink(link) {
		l, _ := proxylink.Parse(link)
		s.Protocol, s.Name, s.Host, s.Port = proxylink.Protocol(link), l.Name, l.Host, l.Port
		return s
	}

	if scheme, _, ok := strings.Cut(link, "://"); ok && strings.EqualFold(scheme, "ss") {
		// The address stands even where the engines refuse the rest.
		server, _ := sharelink.ParseShadowsocks(link)
		s.Protocol, s.Host, s.Port = "ss", server.Host, server.Port
		s.Name = sharelink.Remark(link)
		return s
	}

	u, err := url.Parse(link)
	if err != nil {
		return s
	}
	switch scheme := strings.ToLower(u.Scheme); scheme {
	case "hy2", "hysteria2":
		s.Protocol = "hysteria2"
	default:
		s.Protocol = scheme
	}
	// url.Parse %-decodes the fragment but keeps '+'; share-link generators
	// (v2rayN-style UrlEncode) use '+' for spaces in remarks.
	s.Name = strings.TrimSpace(strings.ReplaceAll(u.Fragment, "+", " "))

	s.Host = u.Hostname()
	if p, perr := strconv.Atoi(u.Port()); perr == nil && p > 0 && p <= 65535 {
		s.Port = p
	} else if u.Port() == "" && defaultsTo443(s.Protocol) {
		s.Port = 443
	}
	return s
}

// The engines' builders read these links without a port as 443.
func defaultsTo443(protocol string) bool {
	switch protocol {
	case "tuic", "anytls", "trojan", "hysteria2":
		return true
	}
	return false
}
