package mihomoconfig

import (
	"fmt"
	"slices"

	"github.com/glitch-vpn/libglitchcore/internal/hysterialink"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

func hysteria2Proxy(link, name string) (map[string]any, error) {
	l, err := hysterialink.Parse(link)
	if err != nil {
		return nil, err
	}
	if err := refuseMaskStack(l.OtherMasks, true); err != nil {
		return nil, err
	}
	p := map[string]any{
		"name": name, "type": "hysteria2", "server": l.Host, "port": l.Port, "password": l.Password,
		// Without its own timeout, in seconds, the adapter keeps its lock through
		// a handshake: a close and every other dial wait for a silent server.
		"handshake-timeout": 10,
	}
	if l.SNI != "" {
		p["sni"] = l.SNI
	}
	q := l.Query
	if alpn := splitCSV(q.Get("alpn")); len(alpn) > 0 {
		p["alpn"] = alpn
	}
	if pin := q.Get("pinSHA256"); pin != "" {
		q.Set("pcs", pin)
	}
	// The adapter verifies one name. The one it sends is as good as any listed.
	sent := l.SNI
	if sent == "" {
		sent = l.Host
	}
	if slices.Contains(splitCSV(q.Get("vcn")), sent) {
		q.Set("vcn", sent)
	}
	if err := applyCertChecks(p, q); err != nil {
		return nil, err
	}
	if ech, ok := p["ech-opts"].(map[string]any); ok && ech["config"] == nil {
		// The adapter asks its own resolver, and takes an empty answer for no
		// ECH: the name would go out in the clear.
		return nil, linkverdict.New(linkverdict.Unsupported, "mihomo cannot keep the server's name hidden without its ECH key")
	}

	if l.Obfs != "" {
		p["obfs"], p["obfs-password"] = l.Obfs, l.ObfsPassword
	}
	if l.Obfs == "gecko" {
		p["obfs-min-packet-size"], p["obfs-max-packet-size"] = l.MinPacketSize, l.MaxPacketSize
	}
	if l.Ports != "" {
		p["ports"] = l.Ports
		if l.HopMax > 0 {
			p["hop-interval"] = fmt.Sprintf("%d-%d", l.HopMin, l.HopMax)
		}
	}
	// The adapter has no reno, and takes any rate to send at for brutal.
	if l.Up > 0 && l.Congestion != "bbr" && l.Congestion != "reno" {
		p["up"] = fmt.Sprintf("%d bps", l.Up)
	}
	if l.Down > 0 {
		p["down"] = fmt.Sprintf("%d bps", l.Down)
	}
	if l.BBRProfile != "" {
		p["bbr-profile"] = l.BBRProfile
	}
	for key, bytes := range map[string]uint64{
		"initial-stream-receive-window":     l.Windows.InitStream,
		"max-stream-receive-window":         l.Windows.MaxStream,
		"initial-connection-receive-window": l.Windows.InitConnection,
		"max-connection-receive-window":     l.Windows.MaxConnection,
	} {
		if bytes > 0 {
			p[key] = bytes
		}
	}
	return p, nil
}
