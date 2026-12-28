//go:build !no_xray

package xrayconfig

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	xrayCore "github.com/xtls/xray-core/core"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"
)

// CheckLink checks the pool and named-hop builds without resolving or starting xray.
func CheckLink(link, fingerprint string) (bool, error) {
	link = strings.TrimSpace(link)
	if documentlink.Scheme(link) == documentlink.Xray {
		res := &BuildResult{Config: &xrayConf.Config{}, VisionTags: map[string]bool{}}
		if _, err := res.addDocument(link, OutboundTag, "", keepHost); err != nil {
			return false, err
		}
		for _, ob := range res.Config.OutboundConfigs {
			// The WireGuard constructor starts a device. Its document
			// reader validates and builds the client without starting it.
			if ob.Protocol == "wireguard" {
				continue
			}
			if checkOutbound(ob, []string{OutboundTag}, fingerprint) != nil {
				return false, errDocumentSettings
			}
		}
		last := &res.Config.OutboundConfigs[len(res.Config.OutboundConfigs)-1]
		return setDialerProxy(last, chainHopTagPrefix+"check-0") == nil, nil
	}
	ob, _, err := outboundFromLink(link, OutboundTag, keepHost)
	if err != nil {
		return false, err
	}
	return checkLaterHop(link), checkOutbound(*ob, []string{OutboundTag}, fingerprint)
}

// TunnelKeys are the pairs of keys a stored document opens WireGuard tunnels
// with, behind a relay or not, as mihomoconfig.TunnelKeys gives a link's.
func TunnelKeys(link string) (pairs [][2]string) {
	link = strings.TrimSpace(link)
	if documentlink.Scheme(link) != documentlink.Xray {
		return nil
	}
	res := &BuildResult{Config: &xrayConf.Config{}, VisionTags: map[string]bool{}}
	// A relay in the clear is allowed at a private address only, and its name may
	// have one.
	anyHost := func(string) (string, error) { return "127.0.0.1", nil }
	if _, err := res.addDocument(link, OutboundTag, "", anyHost); err != nil {
		return nil
	}
	for _, ob := range res.Config.OutboundConfigs {
		var tunnel xrayConf.WireGuardConfig
		if ob.Protocol != "wireguard" || json.Unmarshal(*ob.Settings, &tunnel) != nil {
			continue
		}
		own, _ := wireGuardKey(tunnel.SecretKey)
		for _, peer := range tunnel.Peers {
			if server, ok := wireGuardKey(peer.PublicKey); ok {
				pairs = append(pairs, [2]string{own, server})
			}
		}
	}
	return pairs
}

// SendsInTheClear says that the protocol which names the target, the last hop's in
// a document, hides it by nothing of its own.
func SendsInTheClear(link string) bool {
	res, err := BuildConfigResolvingAtDial(link)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(res.Config.OutboundConfigs, func(ob xrayConf.OutboundDetourConfig) bool {
		if ob.Tag != OutboundTag || eachStreamSecured(ob.StreamSetting) {
			return false
		}
		switch ob.Protocol {
		case "socks", "http", "trojan":
			return true
		case "vless":
			return !encryptsVLESS(&ob)
		}
		return false
	})
}

func wireGuardKey(written string) (key string, ok bool) {
	inHex, err := xrayConf.ParseWireGuardKey(written)
	if err != nil {
		return "", false
	}
	raw, err := hex.DecodeString(inHex)
	return string(raw), err == nil
}

func checkLaterHop(link string) bool {
	if !chainableOnXray(link) {
		return false
	}
	// Named hops have their own stream settings and retain the link fingerprint.
	ob, _, err := outboundFromLink(link, chainHopTagPrefix+"check-1", keepHost)
	return err == nil && setDialerProxy(ob, chainHopTagPrefix+"check-0") == nil && checkOutbound(*ob, nil, "") == nil
}

func checkOutbound(ob xrayConf.OutboundDetourConfig, proxyTags []string, fingerprint string) error {
	cfg := &xrayConf.Config{OutboundConfigs: []xrayConf.OutboundDetourConfig{ob}}
	built, err := BuildCoreConfig(cfg, proxyTags, fingerprint)
	if err != nil {
		return err
	}
	return instance.CheckOutbound(built.Outbound[0])
}

// BuildCoreConfig applies the session fingerprint, and what REALITY and ECH
// can use of it, before xray validates the config.
func BuildCoreConfig(cfg *xrayConf.Config, proxyTags []string, fingerprint string) (built *xrayCore.Config, err error) {
	ApplyFingerprint(cfg, proxyTags, fingerprint)
	for _, ob := range cfg.OutboundConfigs {
		if err := checkFingerprint(ob.StreamSetting); err != nil {
			return nil, err
		}
		if err := boundHandshake(ob.StreamSetting); err != nil {
			return nil, err
		}
	}
	// Some nested transport settings can panic in the upstream builder.
	defer func() {
		if recover() != nil {
			err = errors.New("xray failed while building the config")
		}
	}()
	return buildWithSafeXHTTPErrors(cfg)
}

func buildWithSafeXHTTPErrors(cfg *xrayConf.Config) (*xrayCore.Config, error) {
	built, err := cfg.Build()
	if err == nil {
		return built, nil
	}
	// Xray can quote a link's option values when it refuses an XHTTP outbound.
	for _, ob := range cfg.OutboundConfigs {
		if stream := ob.StreamSetting; stream == nil || stream.XHTTPSettings == nil {
			continue
		}
		if _, refused := ob.Build(); refused != nil {
			return nil, errors.New("xray rejected a server's XHTTP settings")
		}
	}
	return nil, err
}

// boundHandshake gives a stream, and an XHTTP download of its own, a hello that
// ECH or a current REALITY server can use, and a REALITY spider of Xray's
// default size.
func boundHandshake(stream *xrayConf.StreamConfig) error {
	if stream == nil {
		return nil
	}
	if tls := stream.TLSSettings; tls != nil && tls.ECHConfigList != "" {
		tls.Fingerprint = echFingerprint(tls.Fingerprint)
	}
	if reality := stream.REALITYSettings; reality != nil {
		reality.Fingerprint = realityFingerprint(reality.Fingerprint)
		// The query sets how much Xray asks of a site that answers in the
		// server's place, without a limit.
		reality.SpiderX, _, _ = strings.Cut(reality.SpiderX, "?")
	}
	download, err := xhttpDownloadStreamOf(stream)
	if err != nil {
		return err
	}
	return boundHandshake(download)
}

// realityFingerprint replaces a browser hello that REALITY servers turn away
// with chrome's. Since Xray 26.9.9 they refuse one without an X25519MLKEM768
// share, which only xray's modern fingerprints carry. A name xray itself does
// not take under REALITY stays, for xray to refuse.
func realityFingerprint(name string) string {
	fp := strings.ToLower(name)
	id := xrayTLS.GetFingerprint(fp)
	if id == nil || fp == "unsafe" || fp == "hellogolang" {
		return name
	}
	for _, modern := range xrayTLS.ModernFingerprints {
		if *modern == *id {
			return name
		}
	}
	return "chrome"
}

func checkFingerprint(stream *xrayConf.StreamConfig) error {
	if stream == nil {
		return nil
	}
	if tls := stream.TLSSettings; tls != nil {
		fp := strings.ToLower(tls.Fingerprint)
		if fp != "unsafe" && xrayTLS.GetFingerprint(fp) == nil {
			return linkverdict.New(linkverdict.Invalid, "unknown TLS fingerprint")
		}
	}
	if reality := stream.REALITYSettings; reality != nil {
		fp := strings.ToLower(reality.Fingerprint)
		if fp == "unsafe" || fp == "hellogolang" || xrayTLS.GetFingerprint(fp) == nil {
			return linkverdict.New(linkverdict.Invalid, "invalid REALITY fingerprint")
		}
	}
	return nil
}
