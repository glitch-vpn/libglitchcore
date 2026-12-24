package mihomoconfig

import (
	"encoding/json"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

type finalMask struct {
	Type     string
	Settings json.RawMessage
}

func refuseMasks(p map[string]any, q url.Values) error {
	// Fragmentation and noise are client-side. A pinned connection works
	// without them, whether requested in fm or by the legacy keys.
	raw := strings.TrimSpace(q.Get("fm"))
	if raw == "" {
		return nil
	}
	var masks struct {
		TCP, UDP, QUICParams json.RawMessage
	}
	if json.Unmarshal([]byte(raw), &masks) != nil {
		return linkverdict.New(linkverdict.Unsupported, "cannot apply a final mask on mihomo")
	}
	udp := slices.Contains(udpProxyTypes, p["type"]) || p["network"] == "xhttp" && isXHTTPH3(p["alpn"])
	active, optional := masks.TCP, "fragment"
	if udp {
		active, optional = masks.UDP, "noise"
		if p["type"] != "wireguard" && masks.QUICParams != nil {
			var params map[string]json.RawMessage
			if json.Unmarshal(masks.QUICParams, &params) != nil || len(params) != 0 {
				return linkverdict.New(linkverdict.Unsupported, "cannot apply final mask QUIC parameters on mihomo")
			}
		}
	}
	var stack []finalMask
	if active != nil && json.Unmarshal(active, &stack) != nil {
		return linkverdict.New(linkverdict.Unsupported, "cannot apply a final mask on mihomo")
	}
	repeated := false
	for _, mask := range stack {
		if strings.EqualFold(mask.Type, optional) {
			continue
		}
		if !repeated && mask.repeatsSalamander(p) {
			repeated = true
			continue
		}
		return linkverdict.New(linkverdict.Unsupported, "cannot apply a final mask on mihomo")
	}
	return nil
}

func (m finalMask) repeatsSalamander(p map[string]any) bool {
	if p["type"] != "hysteria2" || p["obfs"] != "salamander" || !strings.EqualFold(m.Type, "salamander") {
		return false
	}
	var settings struct {
		Password   string
		PacketSize any
	}
	if json.Unmarshal(m.Settings, &settings) != nil || settings.Password == "" || settings.Password != p["obfs-password"] {
		return false
	}
	// A positive packet size selects Gecko even when the link calls it salamander.
	switch settings.PacketSize {
	case nil, float64(0), "0", "0-0":
		return true
	}
	return false
}

func refuseStreamSettings(p map[string]any, q url.Values) error {
	if err := refuseMasks(p, q); err != nil {
		return err
	}
	if p["reality-opts"] != nil && q.Get("pqv") != "" {
		return linkverdict.New(linkverdict.Unsupported, "cannot verify a REALITY ML-DSA key on mihomo")
	}
	authority := q.Get("authority")
	if p["network"] != "grpc" || authority == "" {
		return nil
	}

	// Without SNI the adapters use the dial address, with or without its port.
	host := p["server"].(string)
	if p["type"] == "trojan" {
		if sni, _ := p["sni"].(string); sni != "" {
			host = sni
		}
	} else if sni, _ := p["servername"].(string); sni != "" {
		host = sni
	}
	if h, port, err := net.SplitHostPort(authority); err == nil && port == strconv.Itoa(p["port"].(int)) {
		authority = h
	} else if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
		authority = authority[1 : len(authority)-1]
	}
	if !strings.EqualFold(authority, host) {
		return linkverdict.New(linkverdict.Unsupported, "cannot set a separate gRPC authority on mihomo")
	}
	return nil
}
