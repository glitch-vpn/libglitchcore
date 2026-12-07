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
			return linkverdict.New(linkverdict.Unsupported, "cannot use REALITY with XHTTP over HTTP/3")
		}
	} else {
		fp, _ := p["client-fingerprint"].(string)
		switch fp {
		case "", "none":
			if reality {
				return linkverdict.New(linkverdict.Invalid, "missing client fingerprint for REALITY")
			}
		default:
			if !validLinkFingerprint(fp) {
				return linkverdict.New(linkverdict.Invalid, "unknown TLS client fingerprint")
			}
		}
	}
	return validateCertPin(p)
}

// The upstream lookup logs unknown inputs and initializes the random fingerprint.
func validLinkFingerprint(fp string) bool {
	switch fp {
	case "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk":
		return true
	}
	return ValidFingerprint(fp)
}
