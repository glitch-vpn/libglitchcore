//go:build !no_xray

package pinger

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/hysterialink"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
)

func init() {
	registerLinkEngine(linkEngine{
		engine: "xray",
		match: func(trimmed, lower string) bool {
			return strings.HasPrefix(lower, "vless://") ||
				strings.HasPrefix(lower, "vmess://") ||
				strings.HasPrefix(lower, "ss://") ||
				strings.HasPrefix(lower, "trojan://") ||
				hysterialink.IsLink(trimmed) ||
				documentlink.Scheme(trimmed) == documentlink.Xray ||
				proxylink.IsLink(trimmed)
		},
		open: openXrayDialer,
	})
	shareOverRun = xraydialer.ShareECHKeys
}

// A link xray refuses for a capability it lacks (xrayconfig.NotCarriedError)
// is dialled on the fallback engine by the caller; one it refuses for safety is not. core.Dial dispatches through
// the proxy outbound, so the dial needs no SOCKS inbound or TUN.
//
// xray connects on the first byte written, so a server that cannot be reached
// shows as a closed connection, not as a failed dial.
func openXrayDialer(ctx context.Context, link string, settings SessionSettings, resolveAtDial bool) (dialFunc, func(), error) {
	var res *xrayconfig.BuildResult
	var err error
	var way *serverWay
	switch {
	case resolveAtDial:
		res, err = xrayconfig.BuildConfigResolvingAtDial(link)
	case settings.Way != nil:
		way = settings.Way.forLink()
		var unreachable error
		res, err = xrayconfig.BuildProbeConfigBy(link, func(host string) (string, error) {
			var address netip.Addr
			address, _, unreachable = way.server(ctx, host)
			return address.String(), unreachable
		})
		if unreachable != nil {
			return nil, nil, unreachable
		}
	default:
		res, err = xrayconfig.BuildProbeConfig(ctx, link)
	}
	if err != nil {
		var lacking xrayconfig.NotCarriedError
		if errors.As(err, &lacking) {
			return nil, nil, fallsBack{fmt.Errorf("build config: %w", err)}
		}
		return nil, nil, fmt.Errorf("build config: %w", err)
	}
	if err := xrayconfig.ApplyMux(res.Config, res.OutboundTags, res.VisionTags, settings.MuxConcurrency, 0); err != nil {
		return nil, nil, fmt.Errorf("mux settings: %w", err)
	}
	return openXrayConfig(ctx, res, settings.Fingerprint, way)
}

func newXrayProbe(cfg *xrayCore.Config, way *serverWay) (*xrayCore.Instance, error) {
	if way == nil {
		return xraydialer.NewProbe(cfg)
	}
	return xraydialer.NewProbeBy(cfg, way.xrayRoute, wayDNS{way})
}

// wayDNS is the DNS client of a ping's instance: WireGuard has the ping address
// looked up here, and the system's resolver can be the session's tunnel.
type wayDNS struct{ *serverWay }

func (wayDNS) Type() any    { return dns.ClientType() }
func (wayDNS) Start() error { return nil }
func (wayDNS) Close() error { return nil }

func (d wayDNS) LookupIP(host string, option dns.IPOption) ([]net.IP, uint32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeoutMs*time.Millisecond)
	defer cancel()
	address, err := d.address(ctx, host)
	if err != nil {
		return nil, 0, err
	}
	if address.Is4() && !option.IPv4Enable || address.Is6() && !option.IPv6Enable {
		return nil, 0, dns.ErrEmptyResponse
	}
	return []net.IP{address.AsSlice()}, dns.DefaultTTL, nil
}

func (w *serverWay) xrayRoute(ctx context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
	host := ""
	if server.Address.Family().IsDomain() {
		host = server.Address.Domain()
	} else {
		host = server.Address.IP().String()
	}
	address, interfaceName, err := w.server(ctx, host)
	if err != nil {
		return server, "", err
	}
	server.Address = xrayNet.IPAddress(address.AsSlice())
	return server, interfaceName, nil
}

func XrayCandidateHost(candidate owntraffic.Candidate) (string, error) {
	res, err := xrayconfig.BuildManagedProbe(candidate.Link)
	if err != nil {
		return "", owntraffic.Unsupported
	}
	for i := range res.Config.OutboundConfigs {
		ob := &res.Config.OutboundConfigs[i]
		if _, ok := res.ServerDials[ob.Tag]; ok {
			if err := xrayconfig.MarkManagedServerDial(ob, "", ""); err != nil {
				return "", err
			}
		}
	}
	return res.Servers[0], nil
}

func OpenXrayManagedDialer(link string, bind func(xrayconfig.ServerDialTarget) owntraffic.Dial) (*Dialer, error) {
	res, err := xrayconfig.BuildManagedProbe(link)
	if err != nil {
		return nil, owntraffic.Unsupported
	}
	releaseSocket, failures, err := xraydialer.BindManagedSockets(res, bind)
	if err != nil {
		return nil, err
	}
	if len(failures) > 0 {
		releaseSocket()
		for _, ob := range res.Config.OutboundConfigs {
			if ferr, ok := failures[ob.Tag]; ok {
				return nil, ferr
			}
		}
	}
	dial, release, err := openXrayConfig(context.Background(), res, "", nil)
	if err != nil {
		releaseSocket()
		return nil, owntraffic.Unsupported
	}
	return &Dialer{Engine: "xray", Dial: dial, Release: func() {
		releaseSocket()
		release()
	}}, nil
}

func openXrayConfig(ctx context.Context, res *xrayconfig.BuildResult, fingerprint string, way *serverWay) (dialFunc, func(), error) {
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, fingerprint)
	if err != nil {
		return nil, nil, fmt.Errorf("build core config: %w", err)
	}
	instance.StripLogApp(built)
	inst, err := newXrayProbe(built, way)
	if err != nil {
		return nil, nil, fmt.Errorf("new instance: %w", err)
	}
	xraydialer.JoinRun(ctx, inst)
	if err := inst.Start(); err != nil {
		_ = xraydialer.Close(inst)
		return nil, nil, fmt.Errorf("start instance: %w", err)
	}

	dial := func(dialCtx context.Context, _, addr string) (net.Conn, error) {
		if res.ServerDials != nil {
			return xraydialer.DialManagedTCP(dialCtx, inst, "", addr)
		}
		return xraydialer.DialProbe(dialCtx, inst, addr)
	}
	return dial, func() { _ = xraydialer.Close(inst) }, nil
}
