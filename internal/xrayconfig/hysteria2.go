package xrayconfig

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/hysterialink"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
)

const hysteriaTransport = "hysteria"

// outboundFromHysteria2 names every refusal as something Xray lacks: mihomo
// carries the protocol too, always over TLS, and judges the link for itself.
func outboundFromHysteria2(link, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, error) {
	l, err := hysterialink.Parse(link)
	if err != nil {
		return nil, "", err
	}
	stream, err := hysteria2Stream(l)
	if err != nil {
		return nil, "", NotCarriedError{err}
	}
	address, err := resolve(l.Host)
	if err != nil {
		return nil, "", err
	}
	settings, _ := json.Marshal(xrayConf.HysteriaClientConfig{
		Version: 2,
		Address: &xrayConf.Address{Address: xrayNet.ParseAddress(address)},
		Port:    uint16(l.Port),
	})
	raw := json.RawMessage(settings)
	return &xrayConf.OutboundDetourConfig{Protocol: hysteriaTransport, Tag: tag, Settings: &raw, StreamSetting: stream}, l.Host, nil
}

func hysteria2Stream(l hysterialink.Link) (*xrayConf.StreamConfig, error) {
	if l.Ports != "" {
		// Its hop between ports opens sockets for as long as the process runs.
		return nil, linkverdict.New(linkverdict.Unsupported, "hopping between ports is not supported by xray")
	}
	q := l.Query
	tls := &xrayConf.TLSConfig{
		ServerName:           cmp.Or(l.SNI, l.Host),
		ALPN:                 &xrayConf.StringList{"h3"},
		VerifyPeerCertByName: strings.TrimSpace(q.Get("vcn")),
	}
	var err error
	pin := cmp.Or(q.Get("pinSHA256"), q.Get("pcs"), q.Get("hpkp"))
	if tls.PinnedPeerCertSha256, err = certificatePin(sharelink.HexPins(pin)); err != nil {
		return nil, err
	}
	// A pin answers for the certificate without the check.
	if tls.PinnedPeerCertSha256 == "" && sharelink.SkipsVerification(q) {
		return nil, linkverdict.New(linkverdict.Unsafe, "skipping certificate verification is not supported; pin the certificate with pinSHA256")
	}
	if tls.ECHConfigList, err = echConfigList(q.Get("ech"), tls.ServerName); err != nil {
		return nil, err
	}
	mask, err := hysteria2Mask(l)
	if err != nil {
		return nil, err
	}
	network := xrayConf.TransportProtocol(hysteriaTransport)
	return &xrayConf.StreamConfig{
		Network:          &network,
		HysteriaSettings: &xrayConf.HysteriaConfig{Version: 2, Auth: l.Password},
		Security:         "tls",
		TLSSettings:      tls,
		FinalMask:        mask,
	}, nil
}

func hysteria2Mask(l hysterialink.Link) (*xrayConf.FinalMask, error) {
	masks, quic := hysterialink.SplitFinalMask(l.Query.Get("fm"))
	mask, err := linkFinalMask(url.Values{"fm": {masks}, "noises": l.Query["noises"]})
	if err != nil {
		return nil, err
	}
	if mask == nil {
		mask = &xrayConf.FinalMask{}
	}
	if l.Obfs != "" {
		i := slices.IndexFunc(mask.Udp, func(m xrayConf.Mask) bool { return strings.EqualFold(m.Type, "salamander") })
		if i < 0 {
			i = len(mask.Udp)
			mask.Udp = append(mask.Udp, xrayConf.Mask{Type: "salamander"})
		}
		// A panel may put the password in the query and only the size in fm.
		// Keep an explicit mask's password and its position in the stack.
		var written xrayConf.Salamander
		if raw := mask.Udp[i].Settings; raw != nil {
			dec := json.NewDecoder(bytes.NewReader(*raw))
			dec.DisallowUnknownFields()
			if dec.Decode(&written) != nil {
				return nil, errMaskInvalid
			}
			if _, err := written.Build(); err != nil {
				return nil, errMaskInvalid
			}
		}
		if written.Password == "" || written.Password == l.ObfsPassword {
			settings := map[string]string{"password": l.ObfsPassword}
			if l.Obfs == "gecko" {
				settings["packetSize"] = fmt.Sprintf("%d-%d", l.MinPacketSize, l.MaxPacketSize)
			}
			raw, _ := json.Marshal(settings)
			mask.Udp[i].Settings = (*json.RawMessage)(&raw)
		}
	}
	leaveOutUnused(mask, true)
	if err := checkFinalMask(mask); err != nil {
		return nil, err
	}
	mask.QuicParams = hysteria2QUIC(l, quic)
	return mask, nil
}

// hysteria2QUIC leaves out what Xray would refuse the server for.
func hysteria2QUIC(l hysterialink.Link, written json.RawMessage) *xrayConf.QuicParamsConfig {
	var params xrayConf.QuicParamsConfig
	// The rates and windows among them are the reader's.
	_ = json.Unmarshal(written, &params)
	params.Debug, params.MaxIncomingStreams = false, 0
	if params.MaxIdleTimeout < 4 || params.MaxIdleTimeout > 120 {
		params.MaxIdleTimeout = 0
	}
	if params.KeepAlivePeriod < 2 || params.KeepAlivePeriod > 60 {
		// Xray sends none by itself, and a connection idle for 30 seconds ends.
		params.KeepAlivePeriod = 10
	}
	params.BbrProfile, params.Congestion = l.BBRProfile, l.Congestion
	params.BrutalUp, params.BrutalDown = "", ""
	if l.Up > 0 {
		params.BrutalUp = xrayConf.Bandwidth(fmt.Sprintf("%d bps", l.Up))
	} else if params.Congestion == "force-brutal" {
		params.Congestion = ""
	}
	if l.Down > 0 {
		params.BrutalDown = xrayConf.Bandwidth(fmt.Sprintf("%d bps", l.Down))
	}
	params.InitStreamReceiveWindow, params.MaxStreamReceiveWindow = l.Windows.InitStream, l.Windows.MaxStream
	params.InitConnectionReceiveWindow, params.MaxConnectionReceiveWindow = l.Windows.InitConnection, l.Windows.MaxConnection
	return &params
}
