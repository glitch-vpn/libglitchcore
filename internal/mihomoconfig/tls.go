package mihomoconfig

import "github.com/glitch-vpn/libglitchcore/internal/linkverdict"

func validateProxyTLS(p map[string]any) error {
	switch p["type"] {
	case "vless", "vmess":
		if p["tls"] != true {
			return nil
		}
	case "trojan", "anytls":
	default:
		return nil
	}

	_, reality := p["reality-opts"]
	if p["network"] == "xhttp" && isXHTTPH3(p["alpn"]) {
		if reality {
			return linkverdict.New(linkverdict.Unsupported, "XHTTP over HTTP/3 does not support REALITY.")
		}
	} else {
		fp, _ := p["client-fingerprint"].(string)
		switch fp {
		case "", "none":
			if reality {
				return linkverdict.New(linkverdict.Invalid, "REALITY requires a client fingerprint.")
			}
		default:
			if !validLinkFingerprint(fp) {
				return linkverdict.New(linkverdict.Invalid, "Unknown TLS client fingerprint.")
			}
		}
	}
	return validateCertPin(p)
}

// The upstream lookup logs unknown inputs and initializes the random fingerprint.
func validLinkFingerprint(fp string) bool {
	switch fp {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random",
		"chrome120", "firefox120", "safari16", "chrome_psk", "chrome_psk_shuffle",
		"chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk", "randomized":
		return true
	}
	return false
}
