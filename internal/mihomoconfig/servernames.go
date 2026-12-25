package mihomoconfig

import (
	"net/netip"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
)

// ServerNames are the names mihomo looks up to dial these proxies, with whether
// every proxy that names one has its server prove who it is: by a certificate
// that is checked, or by a key.
func ServerNames(proxies []map[string]any) map[string]bool {
	names := map[string]bool{}
	note := func(server any, proves bool) {
		host, _ := server.(string)
		if _, err := netip.ParseAddr(host); host == "" || err == nil {
			return
		}
		before, known := names[host]
		names[host] = proves && (before || !known)
	}
	for _, proxy := range proxies {
		note(proxy["server"], provesServer(proxy))
		peers, _ := proxy["peers"].([]map[string]any)
		for _, peer := range peers {
			note(peer["server"], true)
		}
		xhttp, _ := proxy["xhttp-opts"].(map[string]any)
		if download, _ := xhttp["download-settings"].(map[string]any); download != nil {
			note(download["server"], checksCertificate(download))
		}
	}
	return names
}

// TunnelKeys are the pairs of keys a WireGuard link opens a tunnel with, one for
// each of its servers. A server answers one tunnel of a pair: the last to greet
// it.
func TunnelKeys(link string) []string {
	path, err := pingPath(link, "")
	if err != nil {
		return nil
	}
	var pairs []string
	for _, proxy := range path {
		if proxy["type"] != "wireguard" {
			continue
		}
		private, _ := proxy["private-key"].(string)
		peers, _ := proxy["peers"].([]map[string]any)
		for _, entry := range append([]map[string]any{proxy}, peers...) {
			if public, _ := entry["public-key"].(string); public != "" {
				pairs = append(pairs, awgconfig.KeyPair(private, public))
			}
		}
	}
	return pairs
}

func provesServer(proxy map[string]any) bool {
	switch proxy["type"] {
	case "wireguard":
		return true
	case "ss":
		// The older stream ciphers let anybody's bytes through.
		cipher, _ := proxy["cipher"].(string)
		cipher = strings.ToLower(cipher)
		return strings.Contains(cipher, "gcm") || strings.Contains(cipher, "poly1305")
	case "vmess":
		cipher, _ := proxy["cipher"].(string)
		return checksCertificate(proxy) || cipher != "none" && cipher != "zero"
	case "vless":
		encryption, _ := proxy["encryption"].(string)
		return checksCertificate(proxy) || encryption != ""
	case "trojan", "anytls", "hysteria2", "tuic":
		return !skipsCertificate(proxy)
	}
	return false
}

func checksCertificate(proxy map[string]any) bool {
	return proxy["tls"] == true && !skipsCertificate(proxy)
}

// skipsCertificate: a pinned certificate is checked whatever the switch says.
func skipsCertificate(proxy map[string]any) bool {
	pin, _ := proxy["fingerprint"].(string)
	return proxy["skip-cert-verify"] == true && pin == ""
}
