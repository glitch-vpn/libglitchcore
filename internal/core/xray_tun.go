//go:build !no_xray && !with_tun2socks

package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"runtime"
	"time"

	tun "github.com/metacubex/sing-tun"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

// The TUN's own addresses, the pair mihomo's native TUN takes.
var (
	xrayTunPrefix4 = netip.MustParsePrefix("198.18.0.1/30")
	xrayTunPrefix6 = netip.MustParsePrefix("fdfe:dcba:9876::1/126")
)

// xrayTunSession is the TUN device and the stack in front of one xray session.
type xrayTunSession struct {
	device  tun.Tun // nil when the caller owns it (tests)
	stack   tun.Stack
	handler *xrayTunHandler
	// Frees desktopAdapterGate once the device's Close has returned.
	releaseAdapter func()
}

func (s *xrayTunSession) close() {
	started := time.Now()
	_ = s.stack.Close()
	logTunStep("stack closed", started)
	started = time.Now()
	s.handler.closeUDPFlows()
	logTunStep("UDP flows closed", started)
	if s.device != nil {
		started = time.Now()
		_ = s.device.Close()
		logTunStep("device closed", started)
	}
	if s.releaseAdapter != nil {
		s.releaseAdapter()
	}
}

// startXrayTunStack runs sing-tun's gVisor stack over device, handing every
// flow to handler.
func startXrayTunStack(device tun.Tun, options tun.Options, handler *xrayTunHandler) (*xrayTunSession, error) {
	stack, err := tun.NewStack("gvisor", tun.StackOptions{
		Context:    context.Background(),
		Tun:        device,
		TunOptions: options,
		UDPTimeout: handler.udpTimeout,
		Handler:    handler,
	})
	if err != nil {
		return nil, err
	}
	started := time.Now()
	if err := stack.Start(); err != nil {
		_ = stack.Close()
		return nil, err
	}
	logTunStep("stack started", started)
	return &xrayTunSession{stack: stack, handler: handler}, nil
}

// adapterAsksTheTunnel: the session sets the adapter's DNS to an address that
// only the engine answers, so the engine needs resolvers of its own.
func adapterAsksTheTunnel() bool { return runtime.GOOS == "windows" }

// xrayTunOptions is what sing-tun gets for one session on goos. Windows has
// sing-tun create the adapter and its routes and DNS, and strict route keeps
// DNS and IPv6 from leaving by another interface; everywhere else the
// platform handed over an fd it has already routed.
//
// With auto route, the proxy servers and, when the profile keeps local
// networks direct, the private ranges are left out of the TUN's routes, so
// they take the physical adapter's default.
func xrayTunOptions(goos string, p xrayTunParams, servers []netip.Addr) (tun.Options, error) {
	mtu, _ := currentTun2SocksConfig()
	options := tun.Options{
		Name:         desktopAdapterName,
		MTU:          uint32(mtu),
		Inet4Address: []netip.Prefix{xrayTunPrefix4},
	}
	if goos != "windows" {
		if p.tunFd < 0 {
			return options, errors.New("no TUN fd")
		}
		options.FileDescriptor = p.tunFd
		return options, nil
	}
	options.AutoRoute = true
	options.StrictRoute = true
	options.StrictRouteLocalNetworksDirect = p.routing.LocalNetworks
	if !p.routing.DisableIPv6 {
		options.Inet6Address = []netip.Prefix{xrayTunPrefix6}
	}
	// The adapter's DNS is the TUN's own next address, as on mihomo: sing-tun
	// sets it before the routes, and Windows asks it at once. An address on
	// the adapter's own network has no other way out; xray's DNS rule takes
	// every query by its port.
	options.DNSMode = tun.DNSModeHijack
	for _, prefix := range parkedRoutes(false, p.routing.LocalNetworks, servers) {
		if prefix.Addr().Is4() {
			options.Inet4RouteAddress = append(options.Inet4RouteAddress, prefix)
		} else if !p.routing.DisableIPv6 {
			options.Inet6RouteAddress = append(options.Inet6RouteAddress, prefix)
		}
	}
	return options, nil
}

// startXrayTunLayer opens the platform TUN through sing-tun and runs the
// gVisor stack on it, handing every flow to the instance. It takes the start's
// copy of the platform's fd once the inbounds are built, so a start that fails
// before then still closes it.
func (x *CoreController) startXrayTunLayer(fdCopy *tunCopy, p xrayTunParams) error {
	handler, err := x.newXrayTunHandler(p)
	if err != nil {
		return err
	}
	p.tunFd = fdCopy.take()
	var servers []netip.Addr
	if runtime.GOOS == "windows" {
		started := time.Now()
		servers = serverAddresses(p.serverHosts, lookupIPv4)
		logTunStep("server addresses resolved", started)
	}
	options, err := xrayTunOptions(runtime.GOOS, p, servers)
	if err != nil {
		return err
	}
	device, releaseAdapter, err := openXrayTun(options)
	if err != nil {
		return fmt.Errorf("open tun: %w", err)
	}
	session, err := startXrayTunStack(device, options, handler)
	if err != nil {
		_ = device.Close()
		releaseAdapter()
		return fmt.Errorf("start tun stack: %w", err)
	}
	session.device = device
	session.releaseAdapter = releaseAdapter
	x.xrayTun = session
	log.Println("[tun] sing-tun stack started")
	return nil
}

// newTunDevice and tunLayerStopWait are the tests' seams: a device whose Close
// blocks, and a stop that gives up sooner.
var (
	newTunDevice     = func(options tun.Options) (tun.Tun, error) { return tun.New(options) }
	tunLayerStopWait = 5 * time.Second
)

// openXrayTun opens the device on the desktop adapter. A named adapter (no fd)
// waits on desktopAdapterGate for the previous session's Close, or for the
// keeper's create; release frees the gate and is a no-op for an fd.
func openXrayTun(options tun.Options) (device tun.Tun, release func(), err error) {
	release = func() {}
	if options.FileDescriptor == 0 {
		started := time.Now()
		if release, err = claimDesktopAdapter(); err != nil {
			return nil, nil, err
		}
		logTunStep("adapter gate waited", started)
	}
	started := time.Now()
	if device, err = newTunDevice(options); err != nil {
		release()
		return nil, nil, err
	}
	logTunStep("adapter opened and configured", started)
	return device, release, nil
}

func (x *CoreController) stopXrayTunLayer() {
	session := x.xrayTun
	if session == nil {
		return
	}
	x.xrayTun = nil
	done := make(chan struct{})
	go func() {
		session.close()
		close(done)
	}()
	select {
	case <-done:
		log.Println("[tun] sing-tun stack stopped")
	case <-time.After(tunLayerStopWait):
		log.Println("[tun] sing-tun stack stop timed out; the close carries on")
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
