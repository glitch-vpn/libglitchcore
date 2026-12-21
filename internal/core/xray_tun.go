//go:build !no_xray && !with_tun2socks

package core

import (
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

// adapterAsksTheTunnel: the adapter's DNS is an address on the tunnel's own
// network, which nothing but the engine can answer, so a session that names
// no resolvers is still given some. The desktop tunnel sets that address;
// on Android the platform does.
func adapterAsksTheTunnel() bool { return true }

// errNoTunFd: xray's sockets find their way round an adapter of the core's own
// on Windows alone.
var errNoTunFd = errors.New("no TUN fd")

// xrayFeed is what feeds a run: the tunnel's flows, nil in proxy mode.
type xrayFeed struct{ flows *xrayTunHandler }

func (f xrayFeed) endFlows(refuses func(sessionFlow) bool) {
	if f.flows != nil {
		f.flows.flows.end(refuses)
	}
}

// openXrayTunLayer puts up the tunnel with its flows going to the instance.
// The inbounds are built first, so a start that fails before then still closes
// its copy of the platform's fd.
func (x *CoreController) openXrayTunLayer(platform *tunCopy, run *xrayRun) error {
	if err := run.buildFlows(); err != nil {
		return err
	}
	if platform.fd < 0 && runtime.GOOS != "windows" {
		return errNoTunFd
	}
	if err := x.claimTunnel(tunnelSpecOf(run.session.opts), platform); err != nil {
		return fmt.Errorf("open tun: %w", err)
	}
	return x.tunnel.open(run.flows)
}

func (r *xrayRun) buildFlows() error {
	o := r.session.opts
	sniffing, err := xrayconfig.AppSniffing(o.sniffing, o.routing.LocalNetworks)
	if err != nil {
		return fmt.Errorf("sniffing: %w", err)
	}
	r.flows, err = newXrayTunHandler(r.session, r.inst, sniffing)
	return err
}

// newXrayTunHandler builds the inbounds a session's flows enter by.
func newXrayTunHandler(s *engineSession, inst *xrayCore.Instance, sniffing session.SniffingRequest) (*xrayTunHandler, error) {
	profile := s.opts.routing
	udpTimeoutSec := s.opts.tunUDPTimeoutSec
	if udpTimeoutSec == 0 {
		udpTimeoutSec = defaultTunUDPTimeoutSec
	}
	h := &xrayTunHandler{session: s, udpTimeout: time.Duration(udpTimeoutSec) * time.Second}
	var err error
	newInbound := func(tag string) (*xrayInbound, error) { return newXrayInbound(inst, tag, sniffing) }
	if h.app, err = newInbound(xrayconfig.AppTrafficTag); err != nil {
		return nil, err
	}
	if routingHasForceProxy(profile) {
		if h.forceProxy, err = newInbound(xrayconfig.ForceProxyTag); err != nil {
			return nil, err
		}
	}
	if routingHasForceDirect(profile) {
		if h.forceDirect, err = newInbound(xrayconfig.ForceDirectTag); err != nil {
			return nil, err
		}
	}
	// Android routes per app in VpnService instead.
	if runtime.GOOS != "android" {
		h.split.rules = routing.ProcessRules(profile)
	}
	return h, nil
}
