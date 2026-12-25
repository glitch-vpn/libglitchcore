package mihomoconfig

import "github.com/glitch-vpn/libglitchcore/internal/mierulink"

func mieruProxy(link, name string) (map[string]any, error) {
	s, err := mierulink.Parse(link)
	if err != nil {
		return nil, err
	}
	p := map[string]any{
		"name": name, "type": "mieru", "server": s.Host, "transport": s.Transport, "udp": true,
		"username": s.Username, "password": s.Password,
		"multiplexing": s.Multiplexing, "handshake-mode": s.Handshake, "traffic-pattern": s.TrafficPattern,
	}
	if s.PortRange != "" {
		p["port-range"] = s.PortRange
	} else {
		p["port"] = s.Port
	}
	return p, nil
}
