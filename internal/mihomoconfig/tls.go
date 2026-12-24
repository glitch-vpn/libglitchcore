package mihomoconfig

import (
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/vlessencryption"
)

func validateVision(p map[string]any) error {
	flow, _ := p["flow"].(string)
	encryption, _ := p["encryption"].(string)
	if p["type"] == "vless" && strings.HasPrefix(flow, "xtls-rprx-vision") && p["tls"] != true && (encryption == "" || encryption == vlessencryption.None) {
		return linkverdict.New(linkverdict.Unsupported, "VLESS Vision requires TLS or encryption")
	}
	return nil
}

func validateProxyTLS(p map[string]any) error {
	if err := validateVision(p); err != nil {
		return err
	}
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

// realityFingerprint replaces a hello that REALITY servers turn away with
// chrome's. Since Xray 26.9.9 they refuse one without an X25519MLKEM768 share.
// mihomo's random can settle on ios, which has none.
func realityFingerprint(fp string) string {
	switch fp {
	case "chrome", "firefox", "safari":
		return fp
	}
	if validLinkFingerprint(fp) {
		return "chrome"
	}
	return fp
}

// The upstream lookup logs unknown inputs and initializes the random fingerprint.
func validLinkFingerprint(fp string) bool {
	switch fp {
	case "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk":
		return true
	}
	return ValidFingerprint(fp)
}
