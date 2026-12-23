package xrayconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"slices"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/xtls/xray-core/common/geodata"
	xrayNet "github.com/xtls/xray-core/common/net"
)

// ssCiphers are the methods xray's Shadowsocks outbound builds, the AEAD and
// the 2022 ones; it reports any other as an unknown cipher.
var ssCiphers = []string{
	"aes-128-gcm", "aead_aes_128_gcm",
	"aes-256-gcm", "aead_aes_256_gcm",
	"chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305",
	"xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305",
	"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}

func checkSSCipher(method string) error {
	if !slices.Contains(ssCiphers, strings.ToLower(method)) {
		return linkverdict.New(linkverdict.Unsupported, "shadowsocks method is not supported; xray carries AEAD and 2022 methods only")
	}
	return nil
}

// Xray judges the address it gets, which can be a pre-resolved IPv4 at startup.
func requireVLESSSecurity(address string, secured bool) error {
	if secured || !isPublicHost(address) {
		return nil
	}
	refusal := linkverdict.New(linkverdict.Unsafe, "vless: no TLS, REALITY or VLESS encryption to a public server; xray refuses to carry it in the clear")
	if net.ParseIP(address) == nil {
		return unresolvedServerError{refusal}
	}
	return refusal
}

// unresolvedServerError is the refusal of a server in the clear by a name that
// does not show it private: its address still could.
type unresolvedServerError struct{ error }

func (e unresolvedServerError) Unwrap() error { return e.error }

func certificatePin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	found := false
	for value := range strings.SplitSeq(raw, ",") {
		if value = strings.TrimSpace(value); value == "" {
			continue
		}
		hash, err := hex.DecodeString(strings.ReplaceAll(value, ":", ""))
		if err != nil || len(hash) != sha256.Size {
			return "", linkverdict.New(linkverdict.Invalid, "certificate pin must be a hexadecimal SHA-256 digest")
		}
		found = true
	}
	// xray silently drops a list with no digests, leaving the connection unpinned.
	if !found {
		return "", linkverdict.New(linkverdict.Invalid, "certificate pin list has no SHA-256 digest")
	}
	return raw, nil
}

func isPublicHost(host string) bool {
	if host == "" {
		return true
	}
	if parsed := xrayNet.ParseAddress(host); parsed.Family().IsIP() {
		ip := parsed.IP()
		return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	return !geodata.GetPrivateDomainMatcher().MatchAny(name)
}
