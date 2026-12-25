//go:build !no_xray

package core

import (
	"context"
	"net"
	"slices"

	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

func init() { tunnelKeyReaders = append(tunnelKeyReaders, xrayconfig.TunnelKeys) }

func (r *xrayRun) dialServer(link string) (dial tunnelDialFunc, release func()) {
	i := slices.Index(r.profile.PoolLinks, link)
	if i < 0 {
		return nil, nil
	}
	tag := r.profile.OutboundTags[i]
	byAddress := r.dialBy(xrayconfig.ExitEchoTag, tag)
	outbounds := r.profile.Config.OutboundConfigs
	strategy := outbounds[slices.IndexFunc(outbounds, func(ob xrayConf.OutboundDetourConfig) bool { return ob.Tag == tag })].TargetStrategy
	if strategy == "" {
		return byAddress, func() {} // the server finds the name itself
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if net.ParseIP(host) == nil {
			ip, err := xrayconfig.LookUpThrough(ctx, r.inst, tag, strategy, r.lookup, host)
			if err != nil {
				return nil, err
			}
			addr = net.JoinHostPort(ip.String(), port)
		}
		return byAddress(ctx, network, addr)
	}, func() {}
}
