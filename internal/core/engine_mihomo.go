//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/conninspect"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
	"github.com/metacubex/mihomo/common/observable"
	"github.com/metacubex/mihomo/component/geodata"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/listener/inner"
	mihomoLog "github.com/metacubex/mihomo/log"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

type mihomoEngine struct{}

func (mihomoEngine) ID() string { return "mihomo" }

func (mihomoEngine) Start(x *CoreController, req EngineStartRequest) int32 {
	return x.HandleMihomoStart(req)
}

func (mihomoEngine) Stop(x *CoreController) int32 { return x.HandleMihomoStop() }

func (mihomoEngine) IsRunning(x *CoreController) int32 { return x.HandleMihomoIsRunning() }

func (mihomoEngine) Traffic(x *CoreController) (uint64, uint64, bool) {
	if !x.mihomoSession.running.Load() {
		return 0, 0, false
	}
	rx, tx := x.getMihomoTraffic()
	return rx, tx, true
}

func init() {
	// mihomo's level is a plain package variable its goroutines read on every
	// event, so it is written here, before any of them can exist, and never
	// again by the core. mihomo's own ApplyConfig writes it too, from the
	// config's log-level, which is always silent.
	mihomoLog.SetLevel(mihomoLog.SILENT)
	registerEngine(mihomoEngine{})
	registerEngineVersion("mihomo", func() string { return builtMihomoVersion })
}

var mihomoLogSub observable.Subscription[mihomoLog.Event]

// mihomo publishes every event to its subscribers whatever its own level;
// that level only gates its stdout printer, which the core keeps off so the
// bridge is the one way out.
func startMihomoLogBridge() {
	stopMihomoLogBridge()
	sub := mihomoLog.Subscribe()
	mihomoLogSub = sub
	go func(s observable.Subscription[mihomoLog.Event]) {
		for ev := range s {
			emitLog(mihomoEventLevel(ev.LogLevel), "mihomo", ev.Payload)
			ctl := globalController.Load()
			if ev.LogLevel == mihomoLog.INFO && connInspectEnabled.Load() && ctl != nil {
				if rec, ok := mihomoRejectRecord(ev.Payload); ok {
					ctl.emitConn(rec)
				}
			}
		}
	}(sub)
}

func mihomoEventLevel(l mihomoLog.LogLevel) logfmt.Level {
	switch l {
	case mihomoLog.DEBUG:
		return logfmt.Debug
	case mihomoLog.WARNING:
		return logfmt.Warn
	case mihomoLog.ERROR:
		return logfmt.Error
	default:
		return logfmt.Info
	}
}

func stopMihomoLogBridge() {
	if mihomoLogSub != nil {
		mihomoLog.UnSubscribe(mihomoLogSub) // closes the channel -> goroutine exits
		mihomoLogSub = nil
	}
}

var mihomoConnQuit chan struct{}

// Polls mihomo's tracker into ConnEvent. seen advances even when disabled so
// enabling mid-session doesn't dump a backlog.
func startMihomoConnInspector() {
	stopMihomoConnInspector()
	quit := make(chan struct{})
	mihomoConnQuit = quit
	go func(quit chan struct{}) {
		seen := map[string]struct{}{}
		ticker := time.NewTicker(700 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-quit:
				return
			case <-ticker.C:
				emit := connInspectEnabled.Load()
				current := make(map[string]struct{})
				statistic.DefaultManager.Range(func(t statistic.Tracker) bool {
					info := t.Info()
					id := info.UUID.String()
					current[id] = struct{}{}
					if _, ok := seen[id]; ok {
						return true
					}
					seen[id] = struct{}{}
					if ctl := globalController.Load(); emit && ctl != nil && !mihomoRejected(info.Chain) {
						ctl.emitConn(mihomoConnRecord(info))
					}
					return true
				})
				for id := range seen {
					if _, ok := current[id]; !ok {
						delete(seen, id)
					}
				}
			}
		}
	}(quit)
}

func stopMihomoConnInspector() {
	if mihomoConnQuit != nil {
		close(mihomoConnQuit)
		mihomoConnQuit = nil
	}
}

func mihomoConnRecord(info *statistic.TrackerInfo) conninspect.Record {
	m := info.Metadata
	src := ""
	if m.SrcIP.IsValid() { // the core's own in-tunnel dials have no source
		src = m.SourceAddress()
	}
	host := m.Host
	if host == "" && m.DstIP.IsValid() {
		host = m.DstIP.String()
	}
	inbound := m.InName
	if inbound == "" {
		inbound = m.Type.String()
	}
	rule := strings.TrimSpace(info.Rule + " " + info.RulePayload)
	return conninspect.Record{
		Engine:   "mihomo",
		Src:      src,
		Status:   "accepted",
		Network:  m.NetWork.String(),
		Host:     host,
		Port:     strconv.Itoa(int(m.DstPort)),
		Inbound:  inbound,
		Outbound: info.Chain.String(),
		Rule:     rule,
	}
}

// A chain lists the outbound first and the groups that picked it after.
func mihomoRejected(chain C.Chain) bool {
	return len(chain) > 0 && isMihomoReject(chain[0])
}

func isMihomoReject(outbound string) bool {
	return outbound == "REJECT" || outbound == "REJECT-DROP"
}

// A rejected connection's tracker closes at once, before the inspector's next
// poll, so it is reported from the rule-match line mihomo writes for it:
//
//	[TCP] 127.0.0.1:50000(app.exe) --> ads.example:443 match DomainSuffix(ads.example) using REJECT
//
// The line names no inbound. The core's rules name REJECT directly, never
// through a group, so the outbound must be REJECT itself: a proxy can be
// named "x[REJECT]".
var mihomoMatchLine = regexp.MustCompile(`^\[(TCP|UDP)\] (\S+?)(?:\([^)]*\))? --> (\S+) match (\S+?)(?:\((.*)\))? using (\S+)$`)

func mihomoRejectRecord(line string) (conninspect.Record, bool) {
	m := mihomoMatchLine.FindStringSubmatch(line)
	if m == nil {
		return conninspect.Record{}, false
	}
	outbound := m[6]
	if !isMihomoReject(outbound) {
		return conninspect.Record{}, false
	}
	host, port, err := net.SplitHostPort(m[3])
	if err != nil {
		host, port = m[3], ""
	}
	return conninspect.Record{
		Engine:   "mihomo",
		Src:      m[2],
		Status:   "rejected",
		Network:  strings.ToLower(m[1]),
		Host:     host,
		Port:     port,
		Outbound: outbound,
		Rule:     strings.TrimSpace(m[4] + " " + m[5]),
	}, true
}

// Guarded by coreMutex (only mihomoStart touches it, one engine at a time).
var mihomoHomeDir string

// Points mihomo home at the per-connection dir, else xray.location.asset, so
// GEOSITE/GEOIP find the .dat files; mihomo writes cache.db there too.
// Re-applied on change: mihomo memoizes geo matchers by list name only, so a
// stale cache would keep serving the previous dir's files. An unusable dir
// fails the start - proceeding would silently serve the previous home's geo
// data. Never created: the dir is applied inside the LocalSystem service, where
// creating directories on request would hand the (unauthenticated) command pipe
// a filesystem primitive.
func ensureMihomoHome(optDir string) error {
	dir := strings.TrimSpace(optDir)
	if dir == "" {
		dir = strings.TrimSpace(os.Getenv(xrayAsset))
	}
	if dir == "" {
		return errors.New("no home dir: pass geoAssetsDir, an existing directory the app can write")
	}
	if dir == mihomoHomeDir {
		return nil
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return fmt.Errorf("home dir %q is not an existing directory", dir)
	}
	C.SetHomeDir(dir)
	geodata.ClearGeoSiteCache()
	geodata.ClearGeoIPCache()
	mihomoHomeDir = dir
	return nil
}

func (x *CoreController) HandleMihomoStart(req EngineStartRequest) int32 {
	if x == nil {
		return glitchCoreResultError
	}
	if x.xraySession.running.Load() {
		x.emitStatus(EngineConflictOtherCore, "[mihomo] Start rejected: another engine is running")
		return glitchCoreResultError
	}
	if x.mihomoSession.runsSession(x.sessionGen.Load()) {
		o, err := optsFromRequest(req, "mihomo")
		if err != nil {
			x.emitEngineError("mihomo", "invalid opts", err)
			return glitchCoreResultError
		}
		if o.proxyPort <= 0 {
			if err := noteTrafficBlockTunnel(); err != nil {
				x.emitEngineError("mihomo", "traffic block", err)
				return glitchCoreResultError
			}
		}
		return x.replyAlreadyRunning("mihomo")
	}

	// After the guards: a malformed request must not tear down the live
	// session they protect (EngineError clears client session state).
	o, err := optsFromRequest(req, "mihomo")
	if err != nil {
		x.emitEngineError("mihomo", "invalid opts", err)
		return glitchCoreResultError
	}
	links, err := splitEngineLinks(req.Config)
	if err != nil {
		x.emitEngineError("mihomo", "invalid config", err)
		return glitchCoreResultError
	}

	mark, tun, done, err := x.beginStart(&x.mihomoSession, req.TunFD)
	if err != nil {
		x.emitStatus(EngineError, startFailureText("mihomo", err))
		return glitchCoreResultError
	}
	x.emitStatus(EngineConnecting, "[mihomo] Connecting")
	go func() {
		defer done()
		x.finishStart(&x.mihomoSession, "mihomo", mark, x.mihomoStart(links, tun, o, mark))
	}()
	return glitchCoreResultSuccess
}

// mihomoTunInbound is mihomo's own TUN. An fd is a platform's VpnService TUN
// (Android), left as that platform sets it up. Without one mihomo creates the
// adapter on any platform that has none from its caller, and the user's MTU
// and UDP timeout (SetTun2SocksConfig) apply; mihomo reads the app behind the
// adapter's flows, so the process rules lead. On Windows the strict route
// keeps DNS from leaving by another interface than the TUN: auto-route gives
// the adapter its DNS and metric, and the strict route stops Windows'
// multi-homed resolution and an on-link LAN resolver from answering past the
// hijack.
func mihomoTunInbound(dns dnsconfig.Config, fd int) *mihomoconfig.TunInbound {
	tin := &mihomoconfig.TunInbound{MTU: defaultTunMTU, DNS: dns}
	if fd >= 0 {
		// The start's copy: sing-tun closes the fd it's given on teardown,
		// but ParcelFileDescriptor/NE still owns the original. Until
		// ApplyConfig takes it, the start's done closes it; left open, it
		// keeps the platform's VPN interface up after the plugin closes its
		// own fd.
		tin.FileDescriptor = fd
		return tin
	}
	tin.Device = desktopAdapterName
	tin.MTU, tin.UDPTimeoutSec = currentTun2SocksConfig()
	tin.ProcessFirst = true
	tin.StrictRoute = runtime.GOOS == "windows"
	if tin.StrictRoute {
		tin.RouteAddress = parkedRoutes(false, false, nil)
	}
	return tin
}

func buildMihomoRawConfig(links []string, inbound mihomoconfig.Inbound, opts mihomoconfig.Options, prof routing.Profile) (*mihomoCfg.RawConfig, error) {
	raw, err := mihomoconfig.BuildRawConfig(links, inbound, opts, prof)
	if err != nil {
		return nil, err
	}
	if inbound.Tun != nil && len(inbound.Tun.RouteAddress) > 0 {
		raw.Tun.RouteAddress = parkedRoutes(false, prof.LocalNetworks, nil)
	}
	return raw, nil
}

func (x *CoreController) mihomoStart(links []string, tun *tunCopy, o engineOpts, mark int64) (err error) {
	engineStartGate("mihomo", mark)
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()

	dns, prof, proxyPort := o.dns, o.routing, o.proxyPort

	if already, err := x.prepareStartLocked(&x.mihomoSession, mark, x.mihomoStopLocked); err != nil || already {
		return err
	}
	if x.xraySession.running.Load() {
		x.emitStatus(EngineConflictOtherCore, "[mihomo] Start rejected: another engine is running")
		return errEngineConflict
	}
	x.beginProxySession(o)
	defer func() { x.reportFailedStart("mihomo", mark, err) }()

	// Inbound: proxyPort>0 = loopback mixed, no TUN. Bridge (when tun2socks is
	// linked; Windows + Android via env) = mihomo's tunnel fed in process by a
	// tun2socks-bridged platform TUN, avoiding mihomo's sing-tun (Wintun
	// conflict / Android packages.xml block). Else native sing-tun.
	var inbound mihomoconfig.Inbound
	var bridge *bridgeSetup
	switch {
	case proxyPort > 0:
		// No DNS server in proxy mode (no listener, no fake-ip), but the intent
		// still carries the hosts table, which mihomo honours through its
		// resolver either way.
		inbound = mihomoconfig.Inbound{
			MixedPort: proxyPort,
			DNS:       dns,
			ProxyUser: o.proxyUser,
			ProxyPass: o.proxyPass,
		}
	case x.mihomoUsesBridge(proxyPort):
		inbound, bridge = mihomoBridgeInbound(&dns, prof)
	default:
		if strings.TrimSpace(dns.Mode) == "" {
			dns.Mode = dnsconfig.ModeFakeIP
		}
		if len(dns.NormalizedServers("")) == 0 {
			dns.Servers = []string{dnsconfig.DefaultResolver}
		}
		tin := mihomoTunInbound(dns, tun.fd)
		if tun.fd >= 0 {
			// Android cmfa: seed mihomo's system resolver so bootstrap/proxy
			// hostname resolution works (no-op elsewhere).
			seedMihomoSystemDNS(plainDNSServers(dns))
		}
		inbound = mihomoconfig.Inbound{Tun: tin}
	}

	// The adapter first: a name another process holds fails the start before
	// any config is built, and the gate is free again.
	if inbound.Tun != nil && inbound.Tun.Device != "" {
		release, err := claimDesktopAdapter()
		if err != nil {
			return fmt.Errorf("[mihomo] %w", err)
		}
		x.desktopAdapterRelease = release
	}

	// Home dir must be set before BuildConfig - ParseRawConfig loads geo at parse
	// time for GEOSITE/GEOIP rules. The env snapshot/restore runs here too, or
	// ensureMihomoHome's env fallback would inherit a previous xray session's
	// override.
	applyGeoAssetsDir(o.geoAssetsDir)
	if err := ensureMihomoHome(o.geoAssetsDir); err != nil {
		x.releaseDesktopAdapter()
		return fmt.Errorf("[mihomo] %w", err)
	}
	startMihomoLogBridge()

	raw, err := buildMihomoRawConfig(links, inbound,
		mihomoconfig.Options{Strategy: o.strategy, DisableSniffing: !o.sniffing, ProbeURL: o.probeURL, Fingerprint: o.fingerprint, HopResolver: hopResolver(dns)}, prof)
	if err != nil {
		stopMihomoLogBridge()
		x.releaseDesktopAdapter()
		return fmt.Errorf("[mihomo] config build: %w", err)
	}
	exitNames := mihomoconfig.ProxyNames(links)
	// The proxy-mode listener is bound by the core below, never by the executor
	// (see detachProxyInbound), so a config applied again leaves it alone.
	var proxyInbound C.InboundListener
	parse := func() (*mihomoCfg.Config, error) {
		// The parser can trim the raw IPv6 settings as interfaces change.
		settings := *raw
		cfg, err := mihomoCfg.ParseRawConfig(&settings)
		if err == nil {
			countMihomoOffExit(cfg, &mihomoSessionTraffic, exitNames)
			if detached := detachProxyInbound(cfg); proxyInbound == nil {
				proxyInbound = detached
			}
		}
		return cfg, err
	}
	apply := func(cfg *mihomoCfg.Config, force bool) {
		applyMihomoConfig(cfg, inbound, bridge != nil, prof, force)
	}

	mihomoConfigMu.Lock()
	cfg, err := parse()
	if err != nil {
		mihomoConfigMu.Unlock()
		stopMihomoLogBridge()
		x.releaseDesktopAdapter()
		return fmt.Errorf("[mihomo] config build: %w", err)
	}

	if bridge != nil {
		bridge.adoptDirectBlocks(cfg, prof)
	}
	mihomoSessionTraffic.startSession()

	log.Println("[mihomo] applying config")
	if bridge == nil {
		tun.take()
	}
	// ApplyConfig is void but blocks through TUN creation; a cleared TUN Enable
	// flag is the only success signal (checked below, native TUN mode only).
	applyStarted := time.Now()
	apply(cfg, true)
	tunStarted := listener.GetTunConf().Enable
	var bindErr error
	if proxyInbound != nil {
		bindErr = listenProxyInbound(proxyInbound, o.proxyPort)
	}
	mihomoConfigMu.Unlock()
	if bindErr != nil {
		mihomoTeardown()
		return bindErr
	}
	logTunStep("mihomo config applied", applyStarted)
	if bridge == nil && proxyPort <= 0 && !tunStarted {
		mihomoTeardown()
		x.releaseDesktopAdapter()
		return fmt.Errorf("[mihomo] TUN listener failed to start (see mihomo logs)")
	}
	if bridge != nil {
		if err := x.mihomoStartBridge(bridge, prof, dns, tun.take(), mark); err != nil {
			mihomoTeardown()
			return fmt.Errorf("[mihomo] tun2socks bridge: %w", err)
		}
	} else if proxyPort > 0 {
		log.Printf("[mihomo] Proxy mode: mixed SOCKS/HTTP at 127.0.0.1:%d (no TUN)", proxyPort)
	}
	if proxyPort <= 0 {
		if err := noteTrafficBlockTunnel(); err != nil {
			mihomoTeardown()
			x.releaseDesktopAdapter()
			return fmt.Errorf("[mihomo] traffic block: %w", err)
		}
	}

	x.mihomoSession.up(mark)
	startMihomoConnInspector()
	x.initMihomoServerState(links, o)
	x.configureIPResolve(ipResolveConfig{
		enabled:             o.resolveIP,
		urlV4:               o.ipEchoV4,
		urlV6:               o.ipEchoV6,
		skipV6:              o.dns.DisableIPv6,
		dial:                x.mihomoTunnelDial(mihomoconfig.Target(links), mark),
		localNetworksDirect: o.routing.LocalNetworks,
	})
	x.startLiveness(livenessParams{
		engine:  "mihomo",
		timings: o.liveness,
		traffic: x.mihomoLivenessTraffic,
		probe:   tunnelProber(x.mihomoProbeDial(links, inbound, mark), o.probeURL),
		reset:   func() { x.resetMihomoConnections(mark, parse, apply) },
	})
	log.Println("[mihomo] started")
	return nil
}

// mihomoTunnelDial dials inside mihomo's tunnel, so the core's own probes need
// no loopback listener: proxy "" follows the rules like user traffic, a proxy
// name pins the flow to that proxy or group ahead of every rule; the liveness
// probe and the exit echo are pinned. The dial
// refuses once the session that started at mark has ended: mihomo's tunnel
// outlives the session with only DIRECT left, and an echo retried then would
// leave from the user's own address.
//
// A pinned proxy is dialled directly rather than through the tunnel's handler,
// which retries a failed dial ten times with a growing pause: a probe against
// an exit that refuses at once would reach it ten times for one answer.
func (x *CoreController) mihomoTunnelDial(proxy string, mark int64) tunnelDialFunc {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		if x.sessionGen.Load() != mark {
			return nil, errSessionEnded
		}
		if proxy == "" {
			return inner.HandleTcp(mihomoTunnel.Tunnel, addr, proxy)
		}
		pinned, ok := mihomoProxy(proxy)
		if !ok {
			return nil, fmt.Errorf("proxy %s not found", proxy)
		}
		metadata := &C.Metadata{NetWork: C.TCP, Type: C.INNER, DNSMode: C.DNSNormal, Process: C.MihomoName}
		if err := metadata.SetRemoteAddress(addr); err != nil {
			return nil, err
		}
		return pinned.DialContext(ctx, metadata)
	}
}

// url-test/fallback groups are followed via Now(); load-balance dispatches
// per connection, so its Selected stays nil.
func (x *CoreController) initMihomoServerState(links []string, o engineOpts) {
	servers := serverinfo.FromLinks(links)
	names := mihomoconfig.ProxyNames(links)
	if len(servers) == 0 || len(servers) != len(names) {
		return
	}
	sel := serverinfo.Selection{Engine: "mihomo", Total: len(servers), Servers: servers}
	if len(servers) == 1 {
		s := servers[0]
		sel.Selected = &s
		x.setServerSelection(&sel)
		return
	}
	strat, ok := mihomoconfig.NormalizeStrategy(o.strategy)
	if !ok {
		strat = o.strategy
	}
	sel.Strategy = strat
	x.setServerSelection(&sel)
	if strat != "url-test" && strat != "fallback" {
		return
	}
	nameIdx := make(map[string]int, len(names))
	for i, n := range names {
		nameIdx[n] = i
	}
	x.startSelectionWatch(sel, func() int {
		p, ok := mihomoProxy(mihomoconfig.GroupTag)
		if !ok || p == nil {
			return -1
		}
		g, ok := p.Adapter().(interface{ Now() string })
		if !ok {
			return -1
		}
		idx, ok := nameIdx[g.Now()]
		if !ok {
			return -1
		}
		return idx
	})
}

const mihomoTeardownConfig = "log-level: silent"

// Safe under coreMutex - no controller re-entry.
func mihomoTeardown() {
	mihomoConfigMu.Lock()
	defer mihomoConfigMu.Unlock()
	// The listeners and the TUN close first, so the resolver stands until no
	// packet can arrive: a query between the two would otherwise be answered
	// by mihomo's system client, plain.
	shutdownStarted := time.Now()
	closeProxyInbound()
	executor.Shutdown()
	logTunStep("mihomo listeners and TUN shut down", shutdownStarted)
	closeMihomoProxies()
	mihomoDirectLookup.set(nil)
	if empty, err := mihomoCfg.Parse([]byte(mihomoTeardownConfig)); err == nil {
		emptyStarted := time.Now()
		executor.ApplyConfig(empty, true)
		logTunStep("mihomo empty config applied", emptyStarted)
	}
	// mihomo's tunnel outlives the session and keeps each flow until its own
	// timeout; a stopped session ends the flows it opened.
	closeMihomoConnections(true)
	stopMihomoLogBridge()
	stopMihomoConnInspector()
}

func (x *CoreController) HandleMihomoStop() int32 {
	if x == nil {
		return glitchCoreResultError
	}
	return x.stopEngineSession(&x.mihomoSession, "mihomo", x.mihomoStop)
}

func (x *CoreController) mihomoStop(stopGen int64) error {
	return x.stopEngineInstance("mihomo", &x.mihomoSession, stopGen, x.mihomoStopLocked)
}

// mihomoStopLocked tears the running engine down. The caller holds coreMutex.
func (x *CoreController) mihomoStopLocked() {
	if !x.mihomoSession.running.Load() {
		return
	}
	x.mihomoStopBridge()
	mihomoTeardown()
	x.releaseDesktopAdapter()
	x.mihomoSession.running.Store(false)
	log.Println("[mihomo] stopped")
}

func (x *CoreController) HandleMihomoIsRunning() int32 {
	if x == nil {
		return glitchCoreResultError
	}
	if x.mihomoSession.engaged() {
		return glitchCoreResultSuccess
	}
	return glitchCoreResultError
}

// (rx=down, tx=up), per the xray convention.
func (x *CoreController) getMihomoTraffic() (uint64, uint64) {
	return mihomoSessionTraffic.proxied()
}

// mihomoLivenessTraffic is what the liveness loop reads: what the main exit
// carried for the user's flows, never the core's probes, which dial the proxy
// as mihomo's own and are not counted.
func (x *CoreController) mihomoLivenessTraffic() (rx, tx uint64, ok bool) {
	if !x.mihomoSession.running.Load() {
		return 0, 0, false
	}
	rx, tx = mihomoSessionTraffic.carriedByExit()
	return rx, tx, true
}
