//go:build !no_mihomo && !no_xray && with_tun2socks

package core

import (
	"log"
	"os"
	"runtime"
	"strings"

	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	t2sproxy "github.com/xjasonlyu/tun2socks/v2/proxy"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// The with_tun2socks variant puts mihomo behind the bridge on Windows, so one
// Wintun binding carries both engines. Android uses the core's tunnel: through
// the bridge, mihomo's fake-ip stopped resolving addresses
// (GLITCH_MIHOMO_ANDROID_BRIDGE=1 forces the bridge).
func (x *CoreController) mihomoUsesBridge(proxyPort int) bool {
	if proxyPort > 0 {
		return false
	}
	if runtime.GOOS == "android" {
		return os.Getenv("GLITCH_MIHOMO_ANDROID_BRIDGE") == "1"
	}
	return runtime.GOOS == "windows"
}

// bridgeSetup is what a session on the bridge needs besides the proxies.
type bridgeSetup struct {
	forceProxy  bool // process->proxy rules need flows that always tunnel
	forceDirect bool // process->direct rules need flows that meet the blocks, then go direct
	// directBlocks is the force-direct flows' sub-rule, held when a block is
	// by address: the bridge then checks a flow's name and every address it
	// resolves to against it, as mihomo could only check one.
	directBlocks []C.Rule
}

func (b *bridgeSetup) adoptDirectBlocks(cfg *mihomoCfg.Config, prof routing.Profile) {
	if b.forceDirect && prof.HasAddressBlock() {
		b.directBlocks = cfg.SubRules[mihomoconfig.DirectFlowsSubRule]
	}
}

// Bridge inbound + plan; defaults dns to fake-ip, as on the tunnel.
func mihomoBridgeInbound(dns *dnsconfig.Config, prof routing.Profile) (mihomoconfig.Inbound, *bridgeSetup) {
	if strings.TrimSpace(dns.Mode) == "" {
		dns.Mode = dnsconfig.ModeFakeIP
	}
	if len(dns.NormalizedServers("")) == 0 {
		dns.Servers = []string{dnsconfig.DefaultResolver}
	}
	b := &bridgeSetup{
		forceProxy:  routingHasForceProxy(prof),
		forceDirect: routingHasForceDirect(prof),
	}
	in := mihomoconfig.Inbound{
		Bridge:      true,
		Interface:   physicalInterfaceName(),
		DNS:         *dns,
		ForceProxy:  b.forceProxy,
		ForceDirect: b.forceDirect,
	}
	return in, b
}

func (x *CoreController) mihomoStartBridge(s *engineSession, b *bridgeSetup, dns dnsconfig.Config, tunFd int) error {
	dnsServer := dns.FirstPlainServer()
	if dnsServer == "" {
		dnsServer = dnsconfig.DefaultResolver
	}
	app, forceProxy, forceDirect := mihomoBridgeProxies(s, b)
	if err := x.startTun2socks(tun2socksParams{
		mtu:           s.opts.tunMTU,
		udpTimeoutSec: s.opts.tunUDPTimeoutSec,
		proxy:         app,
		forceProxy:    forceProxy,
		forceDirect:   forceDirect,
		tunFd:         tunFd,
		dnsServer:     dnsServer,
		logLevel:      "warning",
		routing:       s.opts.routing,
	}); err != nil {
		x.stopTun2socks()
		return err
	}
	log.Printf("[mihomo] bridge (%s): tun2socks TUN into mihomo's tunnel", runtime.GOOS)
	return nil
}

// mihomoBridgeProxies are what tun2socks hands flows to; force is nil when
// no process->proxy rule needs flows that always tunnel, and direct when no
// process->direct rule needs flows that meet the blocks.
func mihomoBridgeProxies(s *engineSession, b *bridgeSetup) (app, force, direct t2sproxy.Proxy) {
	app = &mihomoBridgeProxy{session: s}
	if b.forceProxy {
		force = &mihomoBridgeProxy{session: s, inName: mihomoconfig.ForceProxyInName}
	}
	if b.forceDirect {
		direct = &mihomoBridgeProxy{session: s, inName: mihomoconfig.ForceDirectInName, directBlocks: b.directBlocks}
	}
	return app, force, direct
}
