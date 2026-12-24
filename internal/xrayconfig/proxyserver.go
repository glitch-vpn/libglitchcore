package xrayconfig

import (
	"encoding/json"
	"errors"

	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
)

func outboundFromProxy(link, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, error) {
	l, err := proxylink.Parse(link)
	if err != nil {
		if errors.Is(err, proxylink.ErrSkipTLSVerification) {
			return nil, "", linkverdict.New(linkverdict.Unsafe, "skipping certificate verification is not supported; pin the certificate with pcs")
		}
		return nil, "", linkverdict.Wrap(linkverdict.Malformed, "malformed proxy link", err)
	}
	address := &xrayConf.Address{Address: xrayNet.ParseAddress(l.Host)}
	var protocol string
	var settings any
	switch l.Protocol {
	case proxylink.Socks:
		if len(l.Username) > 255 || len(l.Password) > 255 {
			return nil, "", linkverdict.New(linkverdict.Invalid, "credentials for SOCKS5 cannot exceed 255 bytes per field")
		}
		protocol = "socks"
		settings = &xrayConf.SocksClientConfig{Address: address, Port: uint16(l.Port), Username: l.Username, Password: l.Password}
	case proxylink.HTTP:
		protocol = "http"
		settings = &xrayConf.HTTPClientConfig{Address: address, Port: uint16(l.Port), Username: l.Username, Password: l.Password}
	}
	settingsBytes, _ := json.Marshal(settings)
	settingsRaw := json.RawMessage(settingsBytes)

	stream := &xrayConf.StreamConfig{SocketSettings: &xrayConf.SocketConfig{TCPKeepAliveInterval: 15}}
	if l.TLS {
		pin, err := certificatePin(l.Pin)
		if err != nil {
			return nil, "", err
		}
		// Without an sni xray verifies the server's own name.
		stream.Security = "tls"
		stream.TLSSettings = &xrayConf.TLSConfig{ServerName: l.SNI, PinnedPeerCertSha256: pin}
	}
	ob := &xrayConf.OutboundDetourConfig{
		Protocol:      protocol,
		Tag:           tag,
		Settings:      &settingsRaw,
		StreamSetting: stream,
	}
	// The name stays for each dial. The lookup ends a ping whose time ran out.
	if _, err := resolve(l.Host, l.TLS); err != nil {
		return nil, "", err
	}
	return ob, l.Host, nil
}
