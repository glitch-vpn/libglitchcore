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
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	xrayStats "github.com/xtls/xray-core/features/stats"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
)

type xrayEngine struct{}

func (xrayEngine) ID() string { return "xray" }

func (xrayEngine) links(config string) ([]string, error) { return splitLinks(config), nil }

func (xrayEngine) Start(x *CoreController, req EngineStartRequest) int32 {
	return x.HandleXrayStart(req)
}

func (xrayEngine) Stop(x *CoreController) int32 { return x.HandleXrayStop() }

func (xrayEngine) IsRunning(x *CoreController) int32 { return x.HandleXrayIsRunning() }

// startXrayProxy runs the start that binds xray's proxy listener at address,
// where a platform can make the bind exclusive.
var startXrayProxy = func(_ string, start func() error) error { return start() }

func init() {
	// xray accepts a control only while its own dialer is the system one.
	if err := internet.RegisterDialerController(refuseOwnListener); err != nil {
		panic(err)
	}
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
	return x.startSession("xray", req, xrayEngine{}.links, x.launchXray)
}

func (x *CoreController) HandleXrayStop() int32 {
	if x == nil {
		return glitchCoreResultError
	}
	return x.stopSession("xray")
}

func (x *CoreController) HandleXrayIsRunning() int32 {
	if x == nil || !x.engaged("xray") {
		return glitchCoreResultError
	}
	return glitchCoreResultSuccess
}

// xrayGeoFolder is the geo folder the process-wide matcher caches of xray were
// last filled from. Guarded by coreMutex.
var xrayGeoFolder string

// dropXrayGeoMatchersOnFolderChange makes a session on a new geo folder read
// that folder's files. xray caches built matchers per process, keyed by list
// code without the folder, and drops one only when the collector frees it, so
// a session would otherwise match a list an earlier folder's file gave.
func dropXrayGeoMatchersOnFolderChange() {
	folder := os.Getenv(xrayAsset)
	if folder == xrayGeoFolder {
		return
	}
	xraydialer.ForgetGeoLists()
	xrayGeoFolder = folder
}

// xrayRun is xray as one session runs it.
type xrayRun struct {
	session *engineSession
	inst    *xrayCore.Instance
	// The instance's own context: xray ends every connection it accepted or
	// was handed when it is cancelled, which closing the instance does not do.
	life    context.Context
	endLife context.CancelFunc
	managed *xrayManagedSession
	sockets *xraydialer.InstanceSockets
	profile *xrayconfig.BuildResult
	turns   *addressTurns
	lookup  xrayconfig.NameLookup
	// The outbounds' counters, which are atomics.
	stats xrayStats.Manager
	// The user's flows as the dispatcher counts them, for the liveness loop.
	users *xrayUserTraffic
	// nil where no route leads to a choice of servers.
	checks      *xrayPoolChecks
	ipv6Answers directIPv6Answers
	xrayFeed
	closeOnce sync.Once
	closed    chan struct{}
}

// launchXray is xray's start: the instance first, then the tunnel that feeds
// it. The caller holds coreMutex.
func (x *CoreController) launchXray(s *engineSession, tun *tunCopy) error {
	res, err := s.buildXray()
	if err != nil {
		return err
	}
	run, err := s.startXray(res, false)
	if err != nil {
		return err
	}
	if s.opts.proxyPort <= 0 {
		log.Println("[Xray] Starting the TUN layer")
		err := x.openXrayTunLayer(tun, run)
		if err == nil {
			if err = noteTrafficBlockTunnel(); err != nil {
				err = fmt.Errorf("traffic block: %w", err)
			}
		}
		if err != nil {
			x.closeTunnelLayer()
			run.close()
			return fmt.Errorf("[Xray] %w", err)
		}
	}
	log.Println("[Xray] Started successfully, running")
	s.run = run
	x.watch(s, run.watches())
	return nil
}

// buildXray is xray's config for the session's links.
func (s *engineSession) buildXray() (*xrayconfig.BuildResult, error) {
	log.Println("[Xray] Initializing core")

	// Before cfg.Build(): xray resolves geoip.dat/geosite.dat lazily from the
	// env during the build.
	applyGeoAssetsDir(s.opts.geoAssetsDir)
	dropXrayGeoMatchersOnFolderChange()
	s.leaveOutGeoLists(readXrayGeoList)

	log.Printf("[Xray] Parsing link(s)")
	routing := &s.opts.routing
	routing.DirectIPv4First = runtime.GOOS == "windows"
	ds, ok := xrayconfig.NormalizeDomainStrategy(routing.DomainStrategy)
	if !ok {
		return nil, fmt.Errorf("[Xray] invalid domainStrategy %q (want asis|ipifnonmatch|ipondemand)", routing.DomainStrategy)
	}
	routing.DomainStrategy = ds
	balancer := xrayconfig.BalancerOptions{Strategy: s.opts.strategy, ProbeURL: s.opts.probeURL}
	var res *xrayconfig.BuildResult
	var err error
	if s.opts.managedServerDNS {
		res, err = xrayconfig.BuildConfigWithManagedServerDials(s.links, balancer, *routing, xrayconfig.InstanceLogLevel)
	} else {
		s.found = map[string]net.IP{}
		lookup := untilResolverSilent(lookupIPv4)
		var unresolved error
		res, err = xrayconfig.BuildConfigPreResolvedBy(s.links, balancer, *routing, xrayconfig.InstanceLogLevel, func(ctx context.Context, host string) ([]net.IP, error) {
			ips, err := lookup(ctx, host)
			if unresolved == nil {
				unresolved = err
			}
			if err == nil && len(ips) != 0 {
				s.found[host] = ips[0]
			}
			return ips, err
		})
		if unresolved != nil {
			logfmt.Warnf("[Xray] A server's name got no address: %s", lookupFailureReason(unresolved))
		}
	}
	if err != nil {
		return nil, fmt.Errorf("[Xray] Link parse error: %w", err)
	}
	if res.LeftOut > 0 {
		logfmt.Warnf("[Xray] Servers left out of the pool, VLESS in the clear to a name with no address: %d", res.LeftOut)
	}
	return res, nil
}

// lookupFailureReason is the text of a failed lookup for a log that people
// share. The system resolver's error names the host, and a socket's the
// addresses of the machine and of the DNS server.
func lookupFailureReason(err error) string {
	var lookup *net.DNSError
	if errors.As(err, &lookup) {
		return lookup.Err
	}
	reason := err.Error()
	var socket *net.OpError
	if errors.As(err, &socket) {
		reason = strings.ReplaceAll(reason, socket.Error(), socket.Err.Error())
	}
	return reason
}

// startXray brings up an instance of the built profile, with its proxy
// listener when the session is one of proxy mode. After an error nothing of it
// is left.
func (s *engineSession) startXray(res *xrayconfig.BuildResult, changing bool) (_ *xrayRun, err error) {
	o := s.opts
	var managed *xrayManagedSession
	if o.managedServerDNS {
		managed, err = bindXrayManagedSession(res, appTraffic.route)
		if err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				managed.release()
			}
		}()
	}
	cfg := *res.Config

	if len(cfg.OutboundConfigs) == 0 {
		return nil, fmt.Errorf("[Xray] No outbound built from link")
	}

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
	if o.proxyPort <= 0 && adapterAsksTheTunnel() {
		o.dns.Servers = o.dns.NormalizedServers("")
		if len(o.dns.Servers) == 0 {
			o.dns.Servers = resolversOf(o.dnsServer)
		}
	}
	xrayconfig.ApplyDNS(&cfg, o.dns, o.routing)
	tunnelNames := xrayconfig.TunnelNames(&cfg, o.dns)
	if err := xrayconfig.ApplyMux(&cfg, res.OutboundTags, res.VisionTags, o.muxConcurrency, o.xudpConcurrency); err != nil {
		return nil, fmt.Errorf("[Xray] mux settings: %w", err)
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
	endpoint := ""
	if o.proxyPort > 0 {
		if endpoint, err = xrayconfig.ApplyProxyInbound(&cfg, o.proxyPort, o.proxyUser, o.proxyPass); err != nil {
			return nil, fmt.Errorf("[Xray] proxy inbound: %w", err)
		}
		xrayconfig.ApplySniffing(&cfg, o.sniffing, o.routing.LocalNetworks)
	}

	built, err := xrayconfig.BuildCoreConfig(&cfg, res.OutboundTags, o.fingerprint)
	if err != nil {
		return nil, fmt.Errorf("[Xray] Config build failed: %w", err)
	}
	turns := newAddressTurns(res, s.found, s.opts.dns)
	sockets, err := xraydialer.BindSessionSockets(built, res, turns.route, xrayDirectRoute)
	if err != nil {
		return nil, fmt.Errorf("[Xray] Core init failed: %w", err)
	}
	run, err := newXrayRun(context.Background(), s, built, sockets, res.OutboundTags)
	if err != nil {
		sockets.Close()
		return nil, fmt.Errorf("[Xray] Core init failed: %w", err)
	}
	run.profile, run.turns, run.lookup = res, turns, xrayconfig.SessionLookup(&cfg, o.dns)
	run.users.lookup = run.lookup
	defer func() {
		if err != nil {
			if changing {
				run.closeAndWait()
			} else {
				run.close()
			}
		}
	}()
	if tunnelNames != nil {
		names, err := tunnelNames.Build()
		if err == nil {
			err = xraydialer.AddTunnelNames(run.inst, names)
		}
		if err != nil {
			return nil, fmt.Errorf("[Xray] DNS for the tunnel: %w", err)
		}
	}
	if err := run.attachManaged(managed, xrayMuxTags(res.OutboundTags, o)); err != nil {
		return nil, fmt.Errorf("[Xray] managed outbound: %w", err)
	}

	log.Println("[Xray] Starting core")
	if endpoint == "" {
		if err := run.inst.Start(); err != nil {
			return nil, fmt.Errorf("[Xray] Startup failed: %w", err)
		}
	} else if err := startXrayProxy(endpoint, run.inst.Start); err != nil {
		if loopbackport.AddressInUse(err) {
			return nil, &portInUseError{address: endpoint}
		}
		return nil, fmt.Errorf("[Xray] Startup failed: %w", err)
	} else if !waitSocksReady(endpoint) {
		return nil, fmt.Errorf("[Xray] proxy SOCKS not ready at %s", endpoint)
	} else {
		log.Printf("[Xray] Proxy mode: SOCKS5 at %s (no TUN)", endpoint)
	}
	if err := run.stats.Start(); err != nil {
		logfmt.Errorf("[Xray] Stats manager start error: %v", err)
	}
	return run, nil
}

func (r *xrayRun) watches() sessionWatches {
	o := r.session.opts
	// The echo and the probe go through the proxy, ahead of the routing tiers:
	// one that rejects the probe host must not read as link-down. Dialing
	// in-process also works on Android, where our own sockets bypass the VPN.
	dial := r.dial(xrayconfig.ExitEchoTag)
	reset := r.sockets.Reset
	if r.checks != nil {
		reset = func() { r.checks.askAgain(r.sockets.Reset) }
	}
	return sessionWatches{
		selectServer: func() { r.session.initXrayServerState(r.profile, r.stats) },
		echo: ipResolveConfig{
			enabled:             o.resolveIP,
			urlV4:               o.ipEchoV4,
			urlV6:               o.ipEchoV6,
			skipV6:              o.dns.DisableIPv6,
			dial:                dial,
			localNetworksDirect: o.routing.LocalNetworks,
			routing:             o.routing,
			hasRouting:          o.proxyPort <= 0,
			answerIsDirect:      r.ipv6Answers.lookup,
		},
		link: livenessParams{
			engine:  "xray",
			timings: o.liveness,
			traffic: counted(r.users.read),
			probe:   tunnelProber(dial, o.probeURL),
			reset:   reset,
			turns:   r.turns,
		},
	}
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

// newXrayRun builds the session's instance. The user's flows are counted at
// its dispatcher against exitTags, the main exit's outbounds, for the liveness
// loop.
func newXrayRun(ctx context.Context, s *engineSession, cfg *xrayCore.Config, sockets *xraydialer.InstanceSockets, exitTags []string) (*xrayRun, error) {
	run := &xrayRun{session: s, sockets: sockets, users: newXrayUserTraffic(exitTags)}
	if !countUserTraffic(cfg) {
		return nil, errors.New("config has no dispatcher to count the user's traffic at")
	}
	keepFakeAddresses(cfg)
	var err error
	if run.checks, err = checkPools(cfg); err != nil {
		return nil, err
	}
	if s.opts.proxyPort <= 0 {
		ctx = xrayconfig.WithAppAAAAObserver(ctx, run.ipv6Answers.record)
	}
	run.life, run.endLife = context.WithCancel(context.WithValue(context.WithValue(ctx, xrayUserTrafficKey{}, run.users), xrayPoolChecksKey{}, run.checks))
	inst, err := xraydialer.NewSession(run.life, cfg)
	if err != nil {
		run.endLife()
		return nil, err
	}
	run.inst = inst
	sockets.SetSession(inst)
	run.users.inst.Store(inst)
	run.stats, _ = inst.GetFeature(xrayStats.ManagerType()).(xrayStats.Manager)
	// The instance registered its own log app as xray's handler, which holds
	// the config's level for good; the core's follows the verbosity live.
	registerCoreLogHandler()
	return run, nil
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

func (r *xrayRun) attachManaged(managed *xrayManagedSession, mux []xrayMuxTag) error {
	if managed == nil {
		return attachXrayMultiplex(r.inst, nil, mux)
	}
	if err := managed.attach(r.inst, mux...); err != nil {
		return err
	}
	r.managed = managed
	return nil
}

// xrayCloseWait bounds the wait for an instance that does not close; its close
// carries on.
var xrayCloseWait = 5 * time.Second

// closeXrayInstance is a variable for the tests, whose instance may not close.
var closeXrayInstance = xraydialer.Close

func (r *xrayRun) close() {
	started := time.Now()
	select {
	case <-r.stop():
		logTunStep("xray instance closed", started)
	case <-time.After(xrayCloseWait):
		logfmt.Warnf("[Xray] Xray core close timed out after %s", xrayCloseWait)
	}
	registerCoreLogHandler()
}

func (r *xrayRun) closeAndWait() {
	started := time.Now()
	<-r.stop()
	logTunStep("xray instance closed", started)
	registerCoreLogHandler()
}

func (r *xrayRun) stop() <-chan struct{} {
	r.closeOnce.Do(func() {
		r.users.stopDispatching()
		r.endFlows(everyFlow)
		r.endLife()
		r.sockets.Close()
		if r.managed != nil {
			r.managed.release()
		}
		r.closed = make(chan struct{})
		go func() {
			if err := closeXrayInstance(r.inst); err != nil {
				logfmt.Errorf("[Xray] Core shutdown error: %v", err)
			}
			r.users.dispatches.Wait()
			r.sockets.WaitForHops()
			xraydialer.EndSession(r.inst)
			close(r.closed)
		}()
	})
	return r.closed
}

// dial dials inside the instance as the inbound tag names:
// ExitEchoTag takes the proxy ahead of the routing tiers, which is where the
// liveness probe and the exit echo go; AppTrafficTag routes like the user's
// traffic. It refuses once the session is over.
func (r *xrayRun) dial(tag string) tunnelDialFunc {
	return r.dialBy(tag, "")
}

// dialBy is dial by the outbound named, "" for the one the inbound tag leads to.
func (r *xrayRun) dialBy(tag, outboundTag string) tunnelDialFunc {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		if r.session.over.Load() {
			return nil, errSessionEnded
		}
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: tag})
		// xray ends the flow when its context is cancelled: the caller's, or
		// the instance's with the session.
		ctx, cancel := context.WithCancel(ctx)
		endWithInstance := context.AfterFunc(r.life, cancel)
		conn, err := xraydialer.DialTCP(ctx, r.inst, outboundTag, addr)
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

func (r *xrayRun) traffic() (rx, tx uint64) {
	return sumOutboundTraffic(xrayStatsSource{r.stats}, r.profile.TrafficTags)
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
