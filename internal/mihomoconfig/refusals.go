package mihomoconfig

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

func refuseMasks(p map[string]any, q url.Values) error {
	raw := strings.TrimSpace(q.Get("fm"))
	if raw == "" {
		return nil
	}
	var masks struct {
		TCP, UDP []json.RawMessage
	}
	var mismatch *json.UnmarshalTypeError
	if err := json.Unmarshal([]byte(raw), &masks); err != nil && !errors.As(err, &mismatch) {
		return linkverdict.New(linkverdict.Unsupported, "cannot apply a final mask on mihomo")
	}
	udp := slices.Contains(udpProxyTypes, p["type"]) || p["network"] == "xhttp" && isXHTTPH3(p["alpn"])
	if !udp {
		// Shadowsocks sends datagrams to the server independently of TCP.
		if err := refuseMaskStack(masks.TCP, false); err != nil || p["type"] != "ss" {
			return err
		}
	}
	return refuseMaskStack(masks.UDP, true)
}

// refuseMaskStack lets pass what a server does without: a fragment, a noise and
// a hop between its ports are the client's own, a filter is a listener's.
func refuseMaskStack(stack []json.RawMessage, udp bool) error {
	optional := []string{"fragment", "filter"}
	if udp {
		optional = []string{"noise", "udphop", "filter"}
	}
	for _, raw := range stack {
		var mask struct{ Type string }
		if json.Unmarshal(raw, &mask) != nil || !slices.Contains(optional, strings.ToLower(mask.Type)) {
			return linkverdict.New(linkverdict.Unsupported, "cannot apply a final mask on mihomo")
		}
	}
	return nil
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

func unsupportedOption(key string) error {
	return linkverdict.New(linkverdict.Unsupported, "unsupported mihomo "+key)
}
