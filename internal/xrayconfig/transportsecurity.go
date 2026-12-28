package xrayconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"slices"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/vlessencryption"
	"github.com/xtls/xray-core/common/geodata"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"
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

// RequireVLESSSecurity judges the address Xray gets, which can be a pre-resolved
// IPv4 at startup. A name kept for the dial is judged again there, by its address.
func RequireVLESSSecurity(address string, secured bool) error {
	if secured || !isPublicHost(address) {
		return nil
	}
	refusal := linkverdict.New(linkverdict.Unsafe, "vless: no TLS, REALITY or VLESS encryption to a public server; xray refuses to carry it in the clear")
	if net.ParseIP(address) == nil {
		return unresolvedServerError{refusal}
	}
	return refusal
}

// requireVLESSStreamSecurity judges the server at address, and an XHTTP download's
// by the security and the address of its own.
func requireVLESSStreamSecurity(address string, stream *xrayConf.StreamConfig, encryption string, resolve dialResolver) error {
	if encryption != vlessencryption.None {
		return nil
	}
	if err := RequireVLESSSecurity(address, stream.Security != ""); err != nil {
		return err
	}
	reading := *stream // xhttpDownloadStreamOf writes into its stream what extra says
	download, err := xhttpDownloadStreamOf(&reading)
	if err != nil || download == nil || download.Address == nil {
		return err
	}
	if secured(download) {
		return nil
	}
	if address, err = resolve(strings.Trim(download.Address.String(), "[]")); err != nil {
		return err
	}
	return RequireVLESSSecurity(address, false)
}

func secured(stream *xrayConf.StreamConfig) bool {
	return stream != nil && stream.Security != "" && !strings.EqualFold(stream.Security, "none")
}

// eachStreamSecured judges the answers of an XHTTP download by its own stream.
func eachStreamSecured(stream *xrayConf.StreamConfig) bool {
	if !secured(stream) {
		return false
	}
	reading := *stream // xhttpDownloadStreamOf writes into its stream what extra says
	download, err := xhttpDownloadStreamOf(&reading)
	return err == nil && (download == nil || secured(download))
}

func encryptsVLESS(ob *xrayConf.OutboundDetourConfig) bool {
	var settings struct{ Encryption string }
	err := json.Unmarshal(*ob.Settings, &settings)
	return err == nil && settings.Encryption != vlessencryption.None
}

// ProvesItself says that the outbound's server has to show a certificate or hold
// a key, so that a stranger at a wrong address gets nothing out of a dial. A
// proxy is left out even with TLS, and so is a server dialed through another.
func ProvesItself(ob *xrayConf.OutboundDetourConfig) bool {
	stream := ob.StreamSetting
	if stream != nil && stream.SocketSettings != nil && stream.SocketSettings.DialerProxy != "" {
		return false
	}
	switch ob.Protocol {
	case "vmess", "shadowsocks":
		return true
	case "trojan", hysteriaTransport:
		return secured(stream)
	case "vless":
		return secured(stream) || encryptsVLESS(ob)
	}
	return false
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
