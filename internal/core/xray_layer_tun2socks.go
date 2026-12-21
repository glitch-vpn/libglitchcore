//go:build !no_xray && with_tun2socks

package core

import (
	"fmt"
	"sync/atomic"

	t2sproxy "github.com/xjasonlyu/tun2socks/v2/proxy"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

// xrayFeed holds nothing here: the bridge ends its flows as it stops.
type xrayFeed struct{}

func (xrayFeed) endFlows(func(sessionFlow) bool) {}

// openXrayTunLayer puts the tun2socks bridge in front of the instance: one
// bridge proxy per inbound tag a flow can enter by.
func (x *CoreController) openXrayTunLayer(fdCopy *tunCopy, run *xrayRun) error {
	o := run.session.opts
	sniffing, err := xrayconfig.AppSniffing(o.sniffing, o.routing.LocalNetworks)
	if err != nil {
		return fmt.Errorf("sniffing: %w", err)
	}
	newProxy := func(tag string) (t2sproxy.Proxy, error) {
		in, err := newXrayInbound(run.inst, tag, sniffing)
		if err != nil {
			return nil, err
		}
		return newXrayBridgeProxy(run.session, in), nil
	}
	appProxy, err := newProxy(xrayconfig.AppTrafficTag)
	if err != nil {
		return err
	}
	var forceProxy, forceDirect t2sproxy.Proxy
	if routingHasForceProxy(o.routing) {
		if forceProxy, err = newProxy(xrayconfig.ForceProxyTag); err != nil {
			return err
		}
	}
	if routingHasForceDirect(o.routing) {
		if forceDirect, err = newProxy(xrayconfig.ForceDirectTag); err != nil {
			return err
		}
	}
	return x.startTun2socks(tun2socksParams{
		mtu:           o.tunMTU,
		udpTimeoutSec: o.tunUDPTimeoutSec,
		proxy:         appProxy,
		forceProxy:    forceProxy,
		forceDirect:   forceDirect,
		tunFd:         fdCopy.take(),
		dnsServer:     o.dnsServer,
		// Master switch off (default) holds tun2socks silent, whatever the connect logLevel.
		logLevel: xrayconfig.Tun2socksLogLevel(o.logLevel, atomic.LoadInt32(&statusVerbosity) >= 0),
		routing:  o.routing,
	})
}

// adapterAsksTheTunnel: here the adapter's DNS is the caller's own resolver.
func adapterAsksTheTunnel() bool { return false }
