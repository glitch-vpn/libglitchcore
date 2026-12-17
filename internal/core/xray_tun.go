//go:build !no_xray && !with_tun2socks

package core

import (
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

// adapterAsksTheTunnel: the tunnel sets the adapter's DNS to an address that
// only the engine answers, so the engine needs resolvers of its own.
func adapterAsksTheTunnel() bool { return runtime.GOOS == "windows" }

// errNoTunFd: xray's sockets find their way round an adapter of the core's own
// on Windows alone.
var errNoTunFd = errors.New("no TUN fd")

// startXrayTunLayer puts up the tunnel with its flows going to the instance.
// The inbounds are built first, so a start that fails before then still closes
// its copy of the platform's fd.
func (x *CoreController) startXrayTunLayer(platform *tunCopy, p xrayTunParams) error {
	handler, err := x.newXrayTunHandler(p)
	if err != nil {
		return err
	}
	if platform.fd < 0 && runtime.GOOS != "windows" {
		return errNoTunFd
	}
	if err := x.claimTunnel(tunnelSpecOf(p.routing), platform); err != nil {
		return fmt.Errorf("open tun: %w", err)
	}
	x.xrayFlows = handler
	return x.tunnel.open(handler)
}

func (x *CoreController) stopXrayTunLayer() {
	x.closeTunnel()
	if x.xrayFlows != nil {
		x.xrayFlows.closeUDPFlows()
		x.xrayFlows = nil
	}
}

// newXrayTunHandler builds the inbounds a session's flows enter by.
func (x *CoreController) newXrayTunHandler(p xrayTunParams) (*xrayTunHandler, error) {
	_, udpTimeoutSec := currentTun2SocksConfig()
	h := &xrayTunHandler{x: x, mark: p.mark, udpTimeout: time.Duration(udpTimeoutSec) * time.Second}
	var err error
	newInbound := func(tag string) (*xrayInbound, error) { return newXrayInbound(p.instance, tag, p.sniffing) }
	if h.app, err = newInbound(xrayconfig.AppTrafficTag); err != nil {
		return nil, err
	}
	if routingHasForceProxy(p.routing) {
		if h.forceProxy, err = newInbound(xrayconfig.ForceProxyTag); err != nil {
			return nil, err
		}
	}
	if routingHasForceDirect(p.routing) {
		if h.forceDirect, err = newInbound(xrayconfig.ForceDirectTag); err != nil {
			return nil, err
		}
	}
	// Android routes per app in VpnService instead.
	if runtime.GOOS != "android" {
		h.split.rules = routing.ProcessRules(p.routing)
	}
	return h, nil
}
