//go:build !no_xray

package xrayconfig

import (
	"errors"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	xrayCore "github.com/xtls/xray-core/core"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"
)

// CheckLink builds an ordinary outbound without resolving the server or starting xray.
func CheckLink(link, fingerprint string) (laterHop bool, err error) {
	link = strings.TrimSpace(link)
	ob, _, _, err := outboundFromLink(link, OutboundTag, keepHost)
	if err != nil {
		return false, err
	}
	// Named hops retain the link fingerprint even when the main pool overrides it.
	laterHop = chainableOnXray(link) && checkFingerprint(ob.StreamSetting) == nil
	cfg := &xrayConf.Config{OutboundConfigs: []xrayConf.OutboundDetourConfig{*ob}}
	built, err := BuildCoreConfig(cfg, []string{OutboundTag}, fingerprint)
	if err != nil {
		return false, err
	}
	if err := instance.CheckOutbound(built.Outbound[0]); err != nil {
		return false, err
	}
	return laterHop && setDialerProxy(&cfg.OutboundConfigs[0], "previous") == nil, nil
}

// BuildCoreConfig applies the session fingerprint before xray validates the config.
func BuildCoreConfig(cfg *xrayConf.Config, proxyTags []string, fingerprint string) (built *xrayCore.Config, err error) {
	ApplyFingerprint(cfg, proxyTags, fingerprint)
	for _, ob := range cfg.OutboundConfigs {
		if err := checkFingerprint(ob.StreamSetting); err != nil {
			return nil, err
		}
	}
	// Some nested transport settings can panic in the upstream builder.
	defer func() {
		if recover() != nil {
			err = errors.New("xray failed while building the config")
		}
	}()
	return cfg.Build()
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
