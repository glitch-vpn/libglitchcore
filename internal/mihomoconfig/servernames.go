package mihomoconfig

import (
	"net/netip"
	"strings"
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
