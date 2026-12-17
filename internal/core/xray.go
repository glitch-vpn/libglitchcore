//go:build !no_xray

package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	xrayStats "github.com/xtls/xray-core/features/stats"
	xrayConf "github.com/xtls/xray-core/infra/conf"
)

type xrayEngine struct{}

func (xrayEngine) ID() string { return "xray" }

func (xrayEngine) Start(x *CoreController, req EngineStartRequest) int32 {
	return x.HandleXrayStart(req)
}

func (xrayEngine) Stop(x *CoreController) int32 { return x.HandleXrayStop() }

func (xrayEngine) IsRunning(x *CoreController) int32 { return x.HandleXrayIsRunning() }

func (xrayEngine) Traffic(x *CoreController) (uint64, uint64, bool) {
	if !x.xraySession.running.Load() {
		return 0, 0, false
	}
	rx, tx := x.getXrayTraffic()
	return rx, tx, true
}

// startXrayProxy runs the start that binds xray's proxy listener at address,
// where a platform can make the bind exclusive.
var startXrayProxy = func(_ string, start func() error) error { return start() }

func init() {
	xraydialer.InstallManagedDialer()
	if ownTrafficV1Enabled {
		xraydialer.EnableManagedSockets()
	}
	registerEngine(xrayEngine{})
	registerEngineVersion("xray_core", func() string { return builtXrayCoreVersion })
}

func (x *CoreController) HandleXrayStart(req EngineStartRequest) int32 {
	if x == nil {
		return glitchCoreResultError
	}
	if x.mihomoSession.running.Load() {
		x.emitStatus(EngineConflictOtherCore, "[Xray] Start rejected: another engine is running")
		return glitchCoreResultError
	}
	if x.xraySession.runsSession(x.sessionGen.Load()) {
		o, err := optsFromRequest(req, "xray")
		if err != nil {
			x.emitEngineError("Xray", "invalid opts", err)
			return glitchCoreResultError
		}
		if o.proxyPort <= 0 {
			if err := noteTrafficBlockTunnel(); err != nil {
				x.emitEngineError("Xray", "traffic block", err)
				return glitchCoreResultError
			}
		}
		return x.replyAlreadyRunning("Xray")
	}

	// After the guards: a malformed request must not tear down the live
	// session they protect (EngineError clears client session state).
	o, err := optsFromRequest(req, "xray")
	if err != nil {
		x.emitEngineError("Xray", "invalid opts", err)
		return glitchCoreResultError
	}
	mark, tun, done, err := x.beginStart(&x.xraySession, req.TunFD)
	if err != nil {
		x.emitStatus(EngineError, startFailureText("Xray", err))
		return glitchCoreResultError
	}
	x.emitStatus(EngineConnecting, "[Xray] Connecting")
	go func() {
		defer done()
		x.finishStart(&x.xraySession, "Xray", mark, x.xrayStart(req.Config, tun, req.DNS, req.LogLevel, o, mark))
	}()

	return glitchCoreResultSuccess
}

func (x *CoreController) HandleXrayStop() int32 {
	if x == nil {
		return glitchCoreResultError
	}
	return x.stopEngineSession(&x.xraySession, "Xray", x.xrayStop)
}

func (x *CoreController) HandleXrayIsRunning() int32 {
	if x == nil {
		return glitchCoreResultError
	}
	if x.xraySession.engaged() {
		return glitchCoreResultSuccess
	}
	return glitchCoreResultError
}

// xrayGeoFolder is the geo folder the process-wide matcher caches of xray were
// last filled from. Guarded by coreMutex.
var xrayGeoFolder string

// dropXrayGeoMatchersOnFolderChange makes a session on a new geo folder read
// that folder's files. xray caches built matchers per process, keyed by list
// code without the folder, and drops one only when the collector frees it, so
// a session would otherwise match a list an earlier folder's file gave. The
// collector runs first so matchers of ended sessions are not rebuilt, then
// xray's own Reload swaps in empty caches. A reload that fails ends the start:
// continuing would route by the old lists. xray's system dialer holds the last
// instance's outbounds after it closes, and with them the geoip lists of a
// direct outbound's firewall, so it lets go of them first.
func dropXrayGeoMatchersOnFolderChange() error {
	folder := os.Getenv(xrayAsset)
	if folder == xrayGeoFolder {
		return nil
	}
	xraydialer.Release()
	runtime.GC()
	runtime.GC()
	if err := geodata.IPReg.Reload(); err != nil {
		return fmt.Errorf("[Xray] reset geoip lists for %q: %w", folder, err)
	}
	if err := geodata.DomainReg.Reload(); err != nil {
		return fmt.Errorf("[Xray] reset geosite lists for %q: %w", folder, err)
	}
	xrayGeoFolder = folder
	return nil
}

func (x *CoreController) xrayStart(rawconfig string, tun *tunCopy, dnsServer string, logLevel int, o engineOpts, mark int64) (err error) {
	engineStartGate("xray", mark)
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()

	if already, err := x.prepareStartLocked(&x.xraySession, mark, x.xrayStopLocked); err != nil || already {
		return err
	}
	if x.mihomoSession.running.Load() {
		x.emitStatus(EngineConflictOtherCore, "[Xray] Start rejected: another engine is running")
		return errEngineConflict
	}
	x.beginProxySession(o)
	defer func() { x.reportFailedStart("Xray", mark, err) }()
	log.Println("[Xray] Initializing core")

	// Before cfg.Build(): xray resolves geoip.dat/geosite.dat lazily from the
	// env during the build.
	applyGeoAssetsDir(o.geoAssetsDir)
	if err := dropXrayGeoMatchersOnFolderChange(); err != nil {
		return err
	}

	log.Printf("[Xray] Parsing link(s)")
	links := splitLinks(rawconfig)
	routing := o.routing
	// Windows: direct egress must bind the physical NIC (IP_UNICAST_IF), else it
	// loops back through the TUN - a source-IP bind is not enough.
	routing.DirectInterface, routing.DirectSendThrough = xrayDirectEgress()
	ds, ok := xrayconfig.NormalizeDomainStrategy(routing.DomainStrategy)
	if !ok {
		return fmt.Errorf("[Xray] invalid domainStrategy %q (want asis|ipifnonmatch|ipondemand)", routing.DomainStrategy)
	}
	routing.DomainStrategy = ds
	balancer := xrayconfig.BalancerOptions{Strategy: o.strategy, ProbeURL: o.probeURL}
	var res *xrayconfig.BuildResult
	switch {
	case o.managedServerDNS:
		res, err = xrayconfig.BuildConfigWithManagedServerDials(links, balancer, routing, xrayconfig.InstanceLogLevel)
	case trafficBlockUsesPhysicalDNS():
		res, err = xrayconfig.BuildConfigWithServerIPv4Lookup(links, balancer, routing, xrayconfig.InstanceLogLevel, untilResolverSilent(lookupIPv4))
	default:
		res, err = xrayconfig.BuildConfig(links, balancer, routing, xrayconfig.InstanceLogLevel)
	}
	if err != nil {
		return fmt.Errorf("[Xray] Link parse error: %w", err)
	}
	o.routing = routing
	return x.startXrayConfig(res, res.PoolLinks, tun, dnsServer, logLevel, o, mark)
}

// startXrayConfig takes a built profile while coreMutex is held.
func (x *CoreController) startXrayConfig(res *xrayconfig.BuildResult, links []string, tun *tunCopy, dnsServer string, logLevel int, o engineOpts, mark int64) error {
	routing := o.routing

	var managed *xrayManagedSession
	if o.managedServerDNS {
		var err error
		managed, err = bindXrayManagedSession(res, appTraffic.route)
		if err != nil {
			return err
		}
		defer func() {
			if managed != nil {
				managed.release()
			}
		}()
	}
	cfg := *res.Config

	if len(cfg.OutboundConfigs) == 0 {
		return fmt.Errorf("[Xray] No outbound built from link")
	}

	serverDialIPv4s := res.DialIPv4s
	if res.RouteIsBalancer {
		log.Printf("[Xray] Load balancing across %d servers via tags %v", len(res.OutboundTags), res.OutboundTags)
	}

	if cfg.LogConfig == nil {
		cfg.LogConfig = &xrayConf.LogConfig{}
	}
	cfg.LogConfig.LogLevel = xrayconfig.InstanceLogLevel
	cfg.LogConfig.AccessLog = ""
	cfg.LogConfig.ErrorLog = ""
	cfg.LogConfig.DNSLog = false
	// xray's lines name the addresses it dials and resolves; "half" keeps
	// the /16 (IPv6 /32) a support reader needs to tell networks apart.
	// mihomo has no such option, so its lines keep theirs.
	cfg.LogConfig.MaskAddress = "half"
	xrayconfig.ApplyDNS(&cfg, o.dns, routing)
	if err := xrayconfig.ApplyMux(&cfg, res.OutboundTags, res.VisionTags, o.muxConcurrency, o.xudpConcurrency); err != nil {
		return fmt.Errorf("[Xray] mux settings: %w", err)
	}
	cfg.Stats = &xrayConf.StatsConfig{}
	cfg.Policy = &xrayConf.PolicyConfig{
		System: &xrayConf.SystemPolicy{
			StatsInboundUplink:    true,
			StatsInboundDownlink:  true,
			StatsOutboundUplink:   true,
			StatsOutboundDownlink: true,
		},
	}

	// Proxy mode: loopback SOCKS, no tun2socks/TUN - lets the caller verify a
	// config (curl/browser) without admin rights.
	if o.proxyPort > 0 {
		endpoint, perr := xrayconfig.ApplyProxyInbound(&cfg, o.proxyPort, o.proxyUser, o.proxyPass)
		if perr != nil {
			return fmt.Errorf("[Xray] proxy inbound: %w", perr)
		}
		xrayconfig.ApplySniffing(&cfg, o.sniffing, routing.LocalNetworks)
		builtCfg, berr := xrayconfig.BuildCoreConfig(&cfg, res.OutboundTags, o.fingerprint)
		if berr != nil {
			return fmt.Errorf("[Xray] Config build failed: %w", berr)
		}
		var err error
		if x.xrayCoreInstance, err = x.newXraySession(builtCfg, res); err != nil {
			return fmt.Errorf("[Xray] Core init failed: %w", err)
		}
		if err := x.attachXrayManagedSession(managed, xrayMuxTags(res.OutboundTags, o)); err != nil {
			x.xrayRollback()
			return fmt.Errorf("[Xray] managed outbound: %w", err)
		}
		managed = nil
		stats := x.xrayCoreInstance.GetFeature(xrayStats.ManagerType()).(xrayStats.Manager)
		x.xrayTraffic.Store(&xrayTrafficSource{stats: stats, tags: res.TrafficTags})
		x.xraySession.up(mark)
		if err = startXrayProxy(endpoint, x.xrayCoreInstance.Start); err != nil {
			x.xrayRollback()
			if loopbackport.AddressInUse(err) {
				return &portInUseError{address: endpoint}
			}
			return fmt.Errorf("[Xray] Startup failed: %w", err)
		}
		if !waitSocksReady(endpoint) {
			x.xrayRollback()
			return fmt.Errorf("[Xray] proxy SOCKS not ready at %s", endpoint)
		}
		_ = stats.Start()
		x.initXrayServerState(res, links, o, stats)
		x.configureIPResolve(ipResolveConfig{
			enabled:             o.resolveIP,
			urlV4:               o.ipEchoV4,
			urlV6:               o.ipEchoV6,
			skipV6:              o.dns.DisableIPv6,
			dial:                x.xrayTunnelDial(x.xrayCoreInstance, xrayconfig.ExitEchoTag, mark),
			localNetworksDirect: o.routing.LocalNetworks,
		})
		x.startLiveness(livenessParams{
			engine:  "xray",
			timings: o.liveness,
			traffic: x.xrayLivenessTraffic,
			probe:   tunnelProber(x.xrayTunnelDial(x.xrayCoreInstance, xrayconfig.ExitEchoTag, mark), o.probeURL),
			reset:   x.xraySockets.Reset,
		})
		log.Printf("[Xray] Proxy mode: SOCKS5 at %s (no TUN)", endpoint)
		return nil
	}

	builtCfg, err := xrayconfig.BuildCoreConfig(&cfg, res.OutboundTags, o.fingerprint)
	if err != nil {
		return fmt.Errorf("[Xray] Config build failed: %w", err)
	}
	x.xrayCoreInstance, err = x.newXraySession(builtCfg, res)
	if err != nil {
		return fmt.Errorf("[Xray] Core init failed: %w", err)
	}
	if err := x.attachXrayManagedSession(managed, xrayMuxTags(res.OutboundTags, o)); err != nil {
		x.xrayRollback()
		return fmt.Errorf("[Xray] managed outbound: %w", err)
	}
	managed = nil
	stats := x.xrayCoreInstance.GetFeature(xrayStats.ManagerType()).(xrayStats.Manager)
	x.xrayTraffic.Store(&xrayTrafficSource{stats: stats, tags: res.TrafficTags})

	log.Println("[Xray] Starting core")
	x.xraySession.up(mark)
	if err := x.xrayCoreInstance.Start(); err != nil {
		x.xrayRollback()
		return fmt.Errorf("[Xray] Startup failed: %w", err)
	}
	log.Println("[Xray] Core initialized")

	sniffing, err := xrayconfig.AppSniffing(o.sniffing, routing.LocalNetworks)
	if err != nil {
		x.xrayRollback()
		return fmt.Errorf("[Xray] sniffing: %w", err)
	}
	log.Println("[Xray] Starting the TUN layer")
	if err := x.startXrayTunLayer(tun, xrayTunParams{
		instance:    x.xrayCoreInstance,
		sniffing:    sniffing,
		routing:     routing,
		mark:        mark,
		serverHosts: serverDialIPv4s,
		dnsServer:   dnsServer,
		logLevel:    logLevel,
	}); err != nil {
		x.stopXrayTunLayer()
		x.xrayRollback()
		return fmt.Errorf("[Xray] %w", err)
	}
	if o.proxyPort <= 0 {
		if err := noteTrafficBlockTunnel(); err != nil {
			x.stopXrayTunLayer()
			x.xrayRollback()
			return fmt.Errorf("[Xray] traffic block: %w", err)
		}
	}

	if err := stats.Start(); err != nil {
		logfmt.Errorf("[Xray] Stats manager start error: %v", err)
	}

	log.Println("[Xray] Started successfully, running")

	x.initXrayServerState(res, links, o, stats)
	x.configureIPResolve(ipResolveConfig{
		enabled:             o.resolveIP,
		urlV4:               o.ipEchoV4,
		urlV6:               o.ipEchoV6,
		skipV6:              o.dns.DisableIPv6,
		dial:                x.xrayTunnelDial(x.xrayCoreInstance, xrayconfig.ExitEchoTag, mark),
		localNetworksDirect: o.routing.LocalNetworks,
	})
	// Probe inside xray, pinned to the proxy like the exit echo: a tier that
	// rejects the probe host must not read as link-down. Dialing in-process
	// also works on Android, where our own sockets bypass the VPN.
	x.startLiveness(livenessParams{
		engine:  "xray",
		timings: o.liveness,
		traffic: x.xrayLivenessTraffic,
		probe:   tunnelProber(x.xrayTunnelDial(x.xrayCoreInstance, xrayconfig.ExitEchoTag, mark), o.probeURL),
		reset:   x.xraySockets.Reset,
	})

	return nil
}

// waitSocksReady waits for the proxy-mode inbound to accept, for
// GLITCH_SOCKS_READY_TIMEOUT_SEC (SetSocksReadyTimeoutSec) or 5s.
func waitSocksReady(endpoint string) bool {
	budget := 5 * time.Second
	if v, err := strconv.Atoi(os.Getenv("GLITCH_SOCKS_READY_TIMEOUT_SEC")); err == nil && v > 0 && v <= 60 {
		budget = time.Duration(v) * time.Second
	}
	for start := time.Now(); time.Since(start) < budget; time.Sleep(100 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", endpoint, 300*time.Millisecond); err == nil {
			_ = c.Close()
			return true
		}
	}
	return false
}

func (x *CoreController) newXraySession(cfg *xrayCore.Config, res *xrayconfig.BuildResult) (*xrayCore.Instance, error) {
	sockets, err := xraydialer.BindSessionSockets(cfg, res)
	if err != nil {
		return nil, err
	}
	inst, err := x.newXrayInstance(cfg, res.OutboundTags)
	if err != nil {
		sockets.Close()
		return nil, err
	}
	x.xraySockets = sockets
	return inst, nil
}

// newXrayInstance builds the session's instance. The user's flows are counted at
// its dispatcher against exitTags, the main exit's outbounds, for the liveness
// loop.
func (x *CoreController) newXrayInstance(cfg *xrayCore.Config, exitTags []string) (*xrayCore.Instance, error) {
	counter := newXrayUserTraffic(exitTags)
	if !countUserTraffic(cfg) {
		return nil, errors.New("config has no dispatcher to count the user's traffic at")
	}
	life, cancel := context.WithCancel(context.WithValue(context.Background(), xrayUserTrafficKey{}, counter))
	inst, err := xraydialer.NewSession(life, cfg)
	if err != nil {
		cancel()
		return nil, err
	}
	counter.inst.Store(inst)
	x.xrayUserTraffic.Store(counter)
	x.xrayLife, x.xrayLifeCancel = life, cancel
	// The instance registered its own log app as xray's handler, which holds
	// the config's level for good; the core's follows the verbosity live.
	registerCoreLogHandler()
	return inst, nil
}

func (x *CoreController) endXrayLife() {
	if x.xrayLifeCancel != nil {
		x.xrayLifeCancel()
		x.xrayLife, x.xrayLifeCancel = nil, nil
	}
	if x.xraySockets != nil {
		x.xraySockets.Close()
		x.xraySockets = nil
	}
}

func xrayMuxTags(tags []string, o engineOpts) []xrayMuxTag {
	if o.muxConcurrency == 0 {
		return nil
	}
	mux := make([]xrayMuxTag, 0, len(tags))
	for _, tag := range tags {
		mux = append(mux, xrayMuxTag{tag: tag, bypassUDP: o.xudpConcurrency < 0})
	}
	return mux
}

func (x *CoreController) attachXrayManagedSession(managed *xrayManagedSession, mux []xrayMuxTag) error {
	if managed == nil {
		return attachXrayMultiplex(x.xrayCoreInstance, nil, mux)
	}
	if err := managed.attach(x.xrayCoreInstance, mux...); err != nil {
		return err
	}
	x.xrayManaged = managed
	return nil
}

func (x *CoreController) releaseXrayManaged() {
	if x.xrayManaged != nil {
		x.xrayManaged.release()
		x.xrayManaged = nil
	}
}

// xrayRollback undoes a start that got as far as creating the instance.
func (x *CoreController) xrayRollback() {
	x.xraySession.running.Store(false)
	x.xrayTraffic.Store(nil)
	x.xrayUserTraffic.Store(nil)
	x.endXrayLife()
	x.releaseXrayManaged()
	if x.xrayCoreInstance != nil {
		xraydialer.EndSession(x.xrayCoreInstance)
		_ = xraydialer.Close(x.xrayCoreInstance)
		x.xrayCoreInstance = nil
	}
	registerCoreLogHandler()
}

func (x *CoreController) xrayStop(stopGen int64) error {
	return x.stopEngineInstance("xray", &x.xraySession, stopGen, x.xrayStopLocked)
}

// xrayStopLocked closes the TUN layer, the connections xray holds and the
// instance. The caller holds coreMutex.
func (x *CoreController) xrayStopLocked() {
	x.stopXrayTunLayer()
	x.endXrayLife()
	x.releaseXrayManaged()

	if x.xraySession.running.Load() {
		stopping := x.xrayCoreInstance
		xraydialer.EndSession(stopping)
		done := make(chan struct{})
		closeStarted := time.Now()
		go func() {
			if cerr := xraydialer.Close(stopping); cerr != nil {
				logfmt.Errorf("[Xray] Core shutdown error: %v", cerr)
			}
			close(done)
		}()
		select {
		case <-done:
			logTunStep("xray instance closed", closeStarted)
		case <-time.After(5 * time.Second):
			logfmt.Warnf("[Xray] Xray core close timed out after 5s")
		}
		x.xrayCoreInstance = nil
		x.xraySession.running.Store(false)
		x.xrayTraffic.Store(nil)
		x.xrayUserTraffic.Store(nil)
		registerCoreLogHandler()
	}

	log.Println("[Xray] Core stopped")
}

// xrayTunnelDial dials inside the instance as the inbound tag names:
// ExitEchoTag takes the proxy ahead of the routing tiers, which is where the
// liveness probe and the exit echo go; AppTrafficTag routes like the user's
// traffic. Like mihomoTunnelDial it
// refuses once the session that started at mark has ended.
func (x *CoreController) xrayTunnelDial(inst *xrayCore.Instance, tag string, mark int64) tunnelDialFunc {
	life := x.xrayLife
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		if x.sessionGen.Load() != mark {
			return nil, errSessionEnded
		}
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: tag})
		// xray ends the flow when its context is cancelled: the caller's, or
		// the instance's with the session.
		ctx, cancel := context.WithCancel(ctx)
		endWithInstance := context.AfterFunc(life, cancel)
		conn, err := xraydialer.DialTCP(ctx, inst, "", addr)
		if err != nil {
			endWithInstance()
			cancel()
			return nil, err
		}
		return &xrayDialConn{Conn: conn, release: func() {
			endWithInstance()
			cancel()
		}}, nil
	}
}

// xrayDialConn gives up its context when closed.
type xrayDialConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *xrayDialConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// Implement xray's finalmask.TcpMaskConn so XTLS Vision unwraps to the raw *net.TCPConn for splice.
func (*xrayDialConn) TcpMaskConn()        {}
func (c *xrayDialConn) RawConn() net.Conn { return c.Conn }
func (*xrayDialConn) Splice() bool        { return true }

// xrayLivenessTraffic is what the liveness loop reads: the user's own flows
// through the main exit, never the core's probes.
func (x *CoreController) xrayLivenessTraffic() (rx, tx uint64, ok bool) {
	counter := x.xrayUserTraffic.Load()
	if counter == nil {
		return 0, 0, false
	}
	rx, tx = counter.read()
	return rx, tx, true
}

func (x *CoreController) getXrayTraffic() (uint64, uint64) {
	src := x.xrayTraffic.Load()
	if src == nil {
		return 0, 0
	}
	return sumOutboundTraffic(xrayStatsSource{src.stats}, src.tags)
}

func sumOutboundTraffic(src statsSource, tags []string) (rx, tx uint64) {
	if len(tags) == 0 {
		tags = []string{xrayconfig.OutboundTag}
	}
	for _, tag := range tags {
		up, down := outboundTraffic(src, tag)
		rx += down
		tx += up
	}
	return rx, tx
}
