// Package serverinfo extracts server identity from share links for the
// ServerEvent payload. Parsing is lenient - a bad link still yields an entry,
// so indexes always align with the engine's link order.
package serverinfo

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"unicode"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/hysterialink"
	"github.com/glitch-vpn/libglitchcore/internal/mierulink"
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
	Protocol string `json:"protocol,omitempty"`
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

	if documentlink.Scheme(link) != "" {
		return fromDocumentLink(link, s)
	}

	if awgconfig.IsLink(link) {
		s.Protocol = "awg"
		if awgconfig.LinkName(link) != "" { // a raw INI has none
			s.Name = sharelink.Remark(link)
		}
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

	if mierulink.IsLink(link) {
		l, _ := mierulink.Parse(link)
		s.Protocol, s.Name, s.Host, s.Port = "mieru", l.Name, l.Host, l.Port
		return s
	}

	if hysterialink.IsLink(link) {
		l, _ := hysterialink.Parse(link)
		s.Protocol, s.Host, s.Port = "hysteria2", l.Host, l.Port
		s.Name = sharelink.Remark(link)
		return s
	}

	u, err := sharelink.ParseURL(link, "link")
	if err != nil {
		return s
	}
	s.Protocol = strings.ToLower(u.Scheme)
	s.Name = sharelink.Remark(link)

	s.Host = u.Hostname()
	if p, perr := strconv.Atoi(u.Port()); perr == nil && p > 0 && p <= 65535 {
		s.Port = p
	} else if u.Port() == "" && defaultsTo443(s.Protocol) {
		s.Port = 443
	}
	return s
}

func fromDocumentLink(link string, s Server) Server {
	doc, err := documentlink.Parse(link)
	if err != nil {
		return s
	}
	s.Name = doc.Name
	origin := doc.Outbounds[0]
	var protocol, host string
	if doc.Scheme == documentlink.Xray {
		protocol, host, s.Port = xrayDocumentIdentity(doc)
	} else {
		protocol, _ = origin["type"].(string)
		host, _ = doc.Field(origin, "server").(string)
		s.Port = mihomoDocumentPort(doc, protocol)
	}
	switch protocol {
	case "shadowsocks":
		protocol = "ss"
	case "socks5":
		protocol = "socks"
	}
	if !strings.ContainsFunc(protocol, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-'
	}) {
		s.Protocol = protocol
	}
	if !strings.ContainsAny(host, "@/?#") && !strings.ContainsFunc(host, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		s.Host = host
	}
	return s
}

func xrayDocumentIdentity(doc documentlink.Document) (protocol, host string, port int) {
	outbound := doc.Outbounds[0]
	protocol, _ = doc.Field(outbound, "protocol").(string)
	protocol = strings.ToLower(protocol)
	settings, _ := doc.Field(outbound, "settings").(map[string]any)
	if protocol == "wireguard" {
		peer := firstDocumentObject(doc.Field(settings, "peers"))
		endpoint, _ := doc.Field(peer, "endpoint").(string)
		host, portText, err := net.SplitHostPort(endpoint)
		if err != nil {
			return protocol, "", 0
		}
		return protocol, host, parseDocumentPort(portText, 10)
	}
	if protocol == "hysteria" && doc.Field(settings, "version") == json.Number("2") {
		protocol = "hysteria2"
	}
	endpoint := settings
	host, _ = doc.Field(endpoint, "address").(string)
	if host == "" {
		key := "servers"
		if protocol == "vless" || protocol == "vmess" {
			key = "vnext"
		}
		if first := firstDocumentObject(doc.Field(settings, key)); first != nil {
			endpoint = first
			host, _ = doc.Field(endpoint, "address").(string)
		}
	}
	number, _ := doc.Field(endpoint, "port").(json.Number)
	return protocol, host, parseDocumentPort(string(number), 10)
}

func mihomoDocumentPort(doc documentlink.Document, protocol string) int {
	outbound := doc.Outbounds[0]
	var rangeKey string
	switch protocol {
	case "hysteria", "hysteria2":
		rangeKey = "ports"
	case "mieru":
		rangeKey = "port-range"
	}
	if rangeKey != "" {
		ranges, _ := doc.Field(outbound, rangeKey).(string)
		terms := strings.FieldsFunc(ranges, func(r rune) bool { return r == ',' || r == '/' })
		if len(terms) != 0 {
			start, _, _ := strings.Cut(terms[0], "-")
			if port := parseDocumentPort(strings.TrimSpace(start), 10); port != 0 {
				return port
			}
		}
	}
	switch value := doc.Field(outbound, "port").(type) {
	case json.Number:
		return parseDocumentPort(strings.TrimSuffix(value.String(), ".0"), 10)
	case string:
		return parseDocumentPort(value, 0)
	}
	return 0
}

func firstDocumentObject(value any) map[string]any {
	if list, ok := value.([]any); ok && len(list) > 0 {
		first, _ := list[0].(map[string]any)
		return first
	}
	return nil
}

func parseDocumentPort(value string, base int) int {
	if port, err := strconv.ParseInt(value, base, 32); err == nil && port > 0 && port <= 65535 {
		return int(port)
	}
	return 0
}

// The engines' builders read these links without a port as 443.
func defaultsTo443(protocol string) bool {
	switch protocol {
	case "tuic", "anytls", "trojan":
		return true
	}
	return false
}
