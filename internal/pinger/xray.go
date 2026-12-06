//go:build !no_xray

package pinger

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	xrayAppLog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/common/serial"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

func init() {
	registerLinkEngine(linkEngine{
		engine: "xray",
		match: func(trimmed, lower string) bool {
			return strings.HasPrefix(lower, "vless://") ||
				strings.HasPrefix(lower, "vmess://") ||
				strings.HasPrefix(lower, "ss://") ||
				strings.HasPrefix(lower, "trojan://") ||
				proxylink.IsLink(trimmed)
		},
		open: openXrayDialer,
	})
}

// A link xray refuses for a capability it lacks (xrayconfig.NotCarriedError)
// is dialled on the fallback engine by the caller; one it refuses for safety is not. core.Dial dispatches through
// the proxy outbound, so the dial needs no SOCKS inbound or TUN.
//
// xray connects on the first byte written, so a server that cannot be reached
// shows as a closed connection, not as a failed dial.
func openXrayDialer(link string, resolveAtDial bool) (dialFunc, func(), error) {
	var res *xrayconfig.BuildResult
	var err error
	if resolveAtDial {
		res, err = xrayconfig.BuildConfigResolvingAtDial(link)
	} else {
		res, err = xrayconfig.BuildConfig(
			[]string{link},
			xrayconfig.BalancerOptions{},
			xrayconfig.RoutingProfile{},
			"none",
		)
	}
	if err != nil {
		var lacking xrayconfig.NotCarriedError
		if errors.As(err, &lacking) {
			return nil, nil, fallsBack{fmt.Errorf("build config: %w", err)}
		}
		return nil, nil, fmt.Errorf("build config: %w", err)
	}
	return openXrayConfig(res)
}

func XrayCandidateHost(candidate owntraffic.Candidate) (string, error) {
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{candidate.Link}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		return "", owntraffic.Unsupported
	}
	if err := xrayconfig.MarkManagedServerDial(&res.Config.OutboundConfigs[0], "", ""); err != nil {
		return "", err
	}
	return res.Servers[0], nil
}

func OpenXrayManagedDialer(link string, bind func(xrayconfig.ServerDialTarget) owntraffic.Dial) (*Dialer, error) {
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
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
	dial, release, err := openXrayConfig(res)
	if err != nil {
		releaseSocket()
		return nil, owntraffic.Unsupported
	}
	return &Dialer{Engine: "xray", Dial: dial, Release: func() {
		releaseSocket()
		release()
	}}, nil
}

func openXrayConfig(res *xrayconfig.BuildResult) (dialFunc, func(), error) {
	built, err := res.Config.Build()
	if err != nil {
		return nil, nil, fmt.Errorf("build core config: %w", err)
	}
	// An instance registers its log app's handler with xray's log package and
	// leaves it there after it closes, which would take the running session's
	// lines with it.
	logApp := string((&xrayAppLog.Config{}).ProtoReflect().Descriptor().FullName())
	built.App = slices.DeleteFunc(built.App, func(app *serial.TypedMessage) bool { return app.Type == logApp })
	inst, err := xraydialer.NewProbe(built)
	if err != nil {
		return nil, nil, fmt.Errorf("new instance: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, nil, fmt.Errorf("start instance: %w", err)
	}

	dial := func(dialCtx context.Context, _, addr string) (net.Conn, error) {
		if res.ServerDials != nil {
			return xraydialer.DialManagedTCP(dialCtx, inst, "", addr)
		}
		return xraydialer.DialTCP(dialCtx, inst, "", addr)
	}
	return dial, func() { _ = inst.Close() }, nil
}
