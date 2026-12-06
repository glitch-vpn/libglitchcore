package xrayconfig

import (
	"encoding/json"
	"errors"
	"strings"

	xrayConf "github.com/xtls/xray-core/infra/conf"
)

// uTLS fingerprints xray accepts; unknown values are dropped (won't fail config load).
var XrayFingerprints = []string{
	"chrome", "firefox", "safari", "ios", "android", "edge",
	"360", "qq", "random", "randomized", "randomizednoalpn", "unsafe",
}

func ValidXrayFingerprint(fp string) bool {
	for _, f := range XrayFingerprints {
		if f == fp {
			return true
		}
	}
	return false
}

func proxyTagSet(tags []string) map[string]bool {
	set := make(map[string]bool, len(tags))
	for _, t := range tags {
		set[t] = true
	}
	return set
}

// ApplyMux sets the native VLESS and VMess pools; zero TCP concurrency disables both.
// Vision keeps only XUDP. The controller handles negative XUDP as a UDP bypass.
func ApplyMux(cfg *xrayConf.Config, proxyTags []string, visionTags map[string]bool, concurrency, xudpConcurrency int) error {
	if concurrency == 0 {
		return nil
	}
	tagSet := proxyTagSet(proxyTags)
	for i := range cfg.OutboundConfigs {
		ob := &cfg.OutboundConfigs[i]
		if !tagSet[ob.Tag] || ob.Protocol != "vless" && ob.Protocol != "vmess" {
			continue
		}
		tcp := max(concurrency, 0)
		if visionTags[ob.Tag] {
			tcp = 0
		}
		udp := max(xudpConcurrency, 0)
		if tcp == 0 && udp == 0 {
			continue
		}
		if ob.Settings == nil {
			return errors.New("xray multiplex requires outbound settings")
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(*ob.Settings, &fields); err != nil {
			return err
		}
		if fields == nil {
			return errors.New("xray multiplex requires outbound settings")
		}
		mux, err := json.Marshal(xrayConf.MultiplexConfig{
			Concurrency:     int16(min(tcp, 32767)),
			XudpConcurrency: int16(min(udp, 32767)),
		})
		if err != nil {
			return err
		}
		fields["multiplex"] = mux
		raw, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		settings := json.RawMessage(raw)
		ob.Settings = &settings
	}
	return nil
}

func ApplyFingerprint(cfg *xrayConf.Config, proxyTags []string, fp string) {
	fp = strings.TrimSpace(fp)
	if fp == "" || !ValidXrayFingerprint(fp) {
		return
	}
	tagSet := proxyTagSet(proxyTags)
	for i := range cfg.OutboundConfigs {
		ob := &cfg.OutboundConfigs[i]
		if !tagSet[ob.Tag] || ob.StreamSetting == nil {
			continue
		}
		if ob.StreamSetting.TLSSettings != nil {
			ob.StreamSetting.TLSSettings.Fingerprint = fp
		}
		if ob.StreamSetting.REALITYSettings != nil {
			ob.StreamSetting.REALITYSettings.Fingerprint = fp
		}
	}
}
