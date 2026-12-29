//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"runtime"
	"time"

	tun "github.com/metacubex/sing-tun"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// The tunnel's own addresses. The resolver of each is the next one on its
// network (tunnelResolvers).
var (
	tunnelPrefix4 = netip.PrefixFrom(desktopTunnelAddress, 30)
	tunnelPrefix6 = netip.MustParsePrefix("fdfe:dcba:9876::1/126")
)

// tunnelSpec is all that a tunnel takes from a session. It names no server, no
// resolver and no rule, so sessions that differ only in those want equal
// tunnels.
type tunnelSpec struct {
	mtu                 int
	ipv6                bool
	localNetworksDirect bool
}

func tunnelSpecOf(o engineOpts) tunnelSpec {
	return tunnelSpec{mtu: o.tunMTU, ipv6: !o.routing.DisableIPv6, localNetworksDirect: o.routing.LocalNetworks}
}

// tunnel is the device the machine's traffic enters and the stack that reads
// it. It belongs to the core, not to an engine: a session gets its flows from
// the switch and never sees the device.
type tunnel struct {
	spec tunnelSpec
	// The start's copy of the platform's fd, until open takes it.
	platform *tunCopy
	// Frees desktopAdapterGate, once the device's Close has returned.
	releaseAdapter func()
	outside        *outsideNetwork // nil where the platform routes
	flows          flowSwitch
	device         tun.Tun
	stack          tun.Stack
	lost           func() // called when the tunnel's routes are gone
	stopWatch      func() // nil while the routes are not watched
}

// tunnelState is what the controller holds of the tunnel, guarded by coreMutex.
type tunnelState struct {
	tunnel *tunnel
}

// The tests' seams: a device whose Close blocks, and a stop that gives up sooner.
var (
	newTunDevice    = func(options tun.Options) (tun.Tun, error) { return tun.New(options) }
	tunnelCloseWait = 5 * time.Second
)

// claimTunnel takes what the tunnel will stand on. Without a platform's fd that
// is the desktop adapter: it waits for the previous session's Close, or for the
// keeper's create, and fails when another process holds the name.
func (x *CoreController) claimTunnel(spec tunnelSpec, platform *tunCopy) error {
	t := &tunnel{spec: spec, platform: platform, releaseAdapter: func() {}}
	t.lost = func() { x.endLostTunnel(t) }
	if platform.fd < 0 {
		started := time.Now()
		release, err := claimDesktopAdapter()
		if err != nil {
			return err
		}
		logTunStep("adapter gate waited", started)
		outside, err := followOutsideNetwork(func() { go x.resetOverMovedNetwork(t) })
		if err != nil {
			release()
			return fmt.Errorf("follow the default interface: %w", err)
		}
		t.releaseAdapter, t.outside = release, outside
	}
	x.tunnel = t
	setSingTunAdmission(x.admitTCPFlow)
	return nil
}

// resetOverMovedNetwork has the session on t dial its servers anew. It waits out
// a start, a change or a stop under way, so a move reaches the session that comes
// of it, and none once t is closed.
func (x *CoreController) resetOverMovedNetwork(t *tunnel) {
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	if x.tunnel == t {
		x.requestServerConnectionReset()
	}
}

// closeTunnel ends the tunnel, opened or only claimed. It gives up waiting on a
// Close that hangs, which then carries on and holds the adapter's gate.
func (x *CoreController) closeTunnel() {
	done := x.beginTunnelClose()
	if done == nil {
		return
	}
	select {
	case <-done:
		log.Println("[tun] tunnel closed")
	case <-time.After(tunnelCloseWait):
		log.Println("[tun] tunnel close timed out; it carries on")
	}
}

func (x *CoreController) beginTunnelClose() <-chan struct{} {
	t := x.tunnel
	if t == nil {
		return nil
	}
	x.tunnel = nil
	setSingTunAdmission(nil)
	done := make(chan struct{})
	x.tunClosed = done
	go func() {
		t.close()
		close(done)
	}()
	return done
}

// open puts the tunnel up with its flows going to session. After an error the
// caller still closes the tunnel.
func (t *tunnel) open(session sessionFlows) error {
	spec := t.spec
	spec.ipv6 = spec.ipv6 && tunnelTakesIPv6()
	options := tunnelOptions(runtime.GOOS, spec, t.platform.take())
	if t.outside != nil {
		options.InterfaceMonitor = t.outside.monitor
	}
	started := time.Now()
	device, err := newTunDevice(options)
	if err != nil {
		return fmt.Errorf("open tun: %w", err)
	}
	t.device = device
	logTunStep("adapter opened and configured", started)
	t.flows.use(session)
	if err := t.startStack(options); err != nil {
		return err
	}
	t.startWatch(options)
	return nil
}

// startStack runs the gVisor stack of sing-tun over the device.
func (t *tunnel) startStack(options tun.Options) error {
	stack, err := tun.NewStack("gvisor", tun.StackOptions{
		Context:    context.Background(),
		Tun:        t.device,
		TunOptions: options,
		Handler:    &t.flows,
	})
	if err != nil {
		return fmt.Errorf("start tun stack: %w", err)
	}
	t.stack = stack
	started := time.Now()
	if err := stack.Start(); err != nil {
		return fmt.Errorf("start tun stack: %w", err)
	}
	logTunStep("stack started", started)
	return nil
}

func (t *tunnel) close() {
	if t.stopWatch != nil {
		t.stopWatch()
	}
	t.flows.close()
	if t.stack != nil {
		started := time.Now()
		_ = t.stack.Close()
		logTunStep("stack closed", started)
	}
	if t.device != nil {
		started := time.Now()
		_ = t.device.Close()
		logTunStep("device closed", started)
	}
	if t.outside != nil {
		t.outside.close()
	}
	t.releaseAdapter()
}

// tunnelOptions is what sing-tun gets for a tunnel on goos. A platform that
// hands over an fd has routed it already; a desktop has sing-tun create the
// adapter and its routes and DNS. On Windows strict route keeps DNS and IPv6
// from leaving by another interface.
//
// The private ranges are left out of the tunnel's routes when local networks
// go direct, so they take the physical adapter's default.
func tunnelOptions(goos string, spec tunnelSpec, platformFd int) tun.Options {
	options := tun.Options{
		Name:         desktopAdapterName,
		MTU:          uint32(spec.mtu),
		Inet4Address: []netip.Prefix{tunnelPrefix4},
	}
	if platformFd >= 0 {
		options.FileDescriptor = platformFd
		return options
	}
	options.AutoRoute = true
	if spec.ipv6 {
		options.Inet6Address = []netip.Prefix{tunnelPrefix6}
	}
	// The adapter's DNS is the tunnel's own next address: sing-tun sets it
	// before the routes, and Windows asks it at once. An address on the
	// adapter's own network has no other way out, and the engines take every
	// query by its port.
	options.DNSMode = tun.DNSModeHijack
	if goos != "windows" {
		options.IPRoute2TableIndex = tun.DefaultIPRoute2TableIndex
		options.IPRoute2RuleIndex = tun.DefaultIPRoute2RuleIndex
		if spec.localNetworksDirect {
			for _, cidr := range routing.LocalNetworkTunBypass {
				options.Inet4RouteExcludeAddress = append(options.Inet4RouteExcludeAddress, netip.MustParsePrefix(cidr))
			}
		}
		return options
	}
	options.StrictRoute = true
	options.StrictRouteLocalNetworksDirect = spec.localNetworksDirect
	for _, prefix := range parkedRoutes(false, spec.localNetworksDirect) {
		if prefix.Addr().Is4() {
			options.Inet4RouteAddress = append(options.Inet4RouteAddress, prefix)
		} else if spec.ipv6 {
			options.Inet6RouteAddress = append(options.Inet6RouteAddress, prefix)
		}
	}
	return options
}
