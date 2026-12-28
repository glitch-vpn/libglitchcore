//go:build !no_xray

package pinger

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/hysterialink"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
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
		oneTunnel: func(link string) bool {
			if documentlink.Scheme(strings.TrimSpace(link)) != documentlink.Xray {
				return false
			}
			res, err := xrayconfig.BuildConfigResolvingAtDial(link)
			return err == nil && slices.ContainsFunc(res.Config.OutboundConfigs, isWireGuard)
		},
		inTheClear: xrayconfig.SendsInTheClear,
		open:       openXrayDialer,
	})
	shareOverRun = xraydialer.ShareECHKeys
}

// A link xray refuses for a capability it lacks (xrayconfig.NotCarriedError)
// is dialled on the fallback engine by the caller; one it refuses for safety is not. core.Dial dispatches through
// the proxy outbound, so the dial needs no SOCKS inbound or TUN.
//
// xray connects on the first byte written, so a server that cannot be reached
// shows as a closed connection, not as a failed dial.
func openXrayDialer(ctx context.Context, link string, settings SessionSettings, way Way, resolveAtDial bool) (dialFunc, func(), error) {
	var res *xrayconfig.BuildResult
	var err error
	switch {
	case resolveAtDial:
		res, err = xrayconfig.BuildConfigResolvingAtDial(link)
	case way != nil:
		var unreachable error
		res, err = xrayconfig.BuildProbeConfigBy(link, func(host string) (string, error) {
			var address netip.Addr
			address, _, unreachable = way(ctx, host)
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
	if way != nil && slices.ContainsFunc(res.Config.OutboundConfigs, isWireGuard) {
		// It has the ping address looked up by the system, in the tunnel.
		return nil, nil, ErrNotMeasured
	}
	if err := xrayconfig.ApplyMux(res.Config, res.OutboundTags, res.VisionTags, settings.MuxConcurrency, 0); err != nil {
		return nil, nil, fmt.Errorf("mux settings: %w", err)
	}
	return openXrayConfig(ctx, res, settings, way)
}

func isWireGuard(outbound xrayConf.OutboundDetourConfig) bool {
	return strings.EqualFold(outbound.Protocol, "wireguard")
}

func (way Way) xrayRoute() xraydialer.SocketRoute {
	if way == nil {
		return nil
	}
	return func(ctx context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
		address, interfaceName, err := way(ctx, strings.Trim(server.Address.String(), "[]"))
		if err == nil {
			server.Address = xrayNet.IPAddress(address.AsSlice())
		}
		return server, interfaceName, err
	}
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
	dial, release, err := openXrayConfig(context.Background(), res, SessionSettings{}, nil)
	if err != nil {
		releaseSocket()
		return nil, owntraffic.Unsupported
	}
	return &Dialer{Engine: "xray", Dial: dial, Release: func() {
		releaseSocket()
		release()
	}}, nil
}

func openXrayConfig(ctx context.Context, res *xrayconfig.BuildResult, settings SessionSettings, way Way) (dialFunc, func(), error) {
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, settings.Fingerprint)
	if err != nil {
		return nil, nil, fmt.Errorf("build core config: %w", err)
	}
	instance.StripLogApp(built)
	open := xraydialer.NewProbe
	if settings.ServersOnly {
		open = xraydialer.NewServersOnlyProbe
	}
	inst, err := open(built, way.xrayRoute())
	if errors.Is(err, xraydialer.ErrECHLookup) {
		return nil, nil, ErrECHLookup
	}
	if err != nil {
		return nil, nil, fmt.Errorf("new instance: %w", err)
	}
	started := false
	defer func() {
		if !started { // after a panic too
			_ = xraydialer.Close(inst)
		}
	}()
	xraydialer.JoinRun(ctx, inst)
	if err := inst.Start(); err != nil {
		return nil, nil, fmt.Errorf("start instance: %w", err)
	}
	started = true

	dial := func(dialCtx context.Context, _, addr string) (net.Conn, error) {
		if res.ServerDials != nil {
			return xraydialer.DialManagedTCP(dialCtx, inst, "", addr)
		}
		return xraydialer.DialProbe(dialCtx, inst, addr)
	}
	return dial, func() { _ = xraydialer.Close(inst) }, nil
}
