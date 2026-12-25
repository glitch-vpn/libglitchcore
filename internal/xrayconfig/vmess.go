package xrayconfig

import (
	"encoding/json"
	"fmt"

	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/vmesslink"
)

// outboundFromVMess takes both link forms vmesslink reads, over the
// transports buildStreamSettings maps. xray dropped the HTTP/2 and QUIC
// transports and allowInsecure; such links fail here, with the reason, rather
// than in xray's builder or as something else. An alterId is left out, as xray
// leaves it out of a document: it sends the AEAD handshake alone, which every
// server since v2ray 4.28 answers whatever its alterId.
func outboundFromVMess(link, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, error) {
	l, err := vmesslink.Parse(link)
	if err != nil {
		return nil, "", linkverdict.Wrap(linkverdict.Malformed, "malformed VMess link", err)
	}
	if l.ID == "" || l.Host == "" {
		return nil, "", linkverdict.New(linkverdict.Malformed, "missing user ID or server host for VMess")
	}
	cipher, err := vmesslink.Cipher(l.Cipher)
	if err != nil {
		return nil, "", err
	}
	q := l.Params
	if l.ChecksCertificateAnyway() {
		for _, key := range []string{"allowInsecure", "insecure", "allow_insecure"} {
			q.Del(key)
		}
	}
	stream, gap, err := buildStreamSettings(l.Host, q)
	if err != nil {
		return nil, "", fmt.Errorf("vmess: %w", err)
	}
	if gap != nil {
		return nil, "", gap
	}

	addrForDial, err := resolve(l.Host)
	if err != nil {
		return nil, "", err
	}
	settings, _ := json.Marshal(&xrayConf.VMessOutboundConfig{
		Address:  &xrayConf.Address{Address: xrayNet.ParseAddress(addrForDial)},
		Port:     uint16(l.Port),
		ID:       l.ID,
		Security: cipher,
	})
	settingsRaw := json.RawMessage(settings)
	return &xrayConf.OutboundDetourConfig{
		Protocol:      "vmess",
		Tag:           tag,
		Settings:      &settingsRaw,
		StreamSetting: stream,
	}, l.Host, nil
}
