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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/conninspect"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
	"github.com/metacubex/mihomo/common/observable"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/resolver"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener/inner"
	mihomoLog "github.com/metacubex/mihomo/log"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

type mihomoEngine struct{}

func (mihomoEngine) ID() string { return "mihomo" }

func (mihomoEngine) links(config string) ([]string, error) { return splitEngineLinks(config) }

func (mihomoEngine) Start(x *CoreController, req EngineStartRequest) int32 {
	return x.HandleMihomoStart(req)
}

func (mihomoEngine) Stop(x *CoreController) int32 { return x.HandleMihomoStop() }

func (mihomoEngine) IsRunning(x *CoreController) int32 { return x.HandleMihomoIsRunning() }

func init() {
	// mihomo's level is a plain package variable its goroutines read on every
	// event, so it is written here, before any of them can exist, and never
	// again by the core. mihomo's own ApplyConfig writes it too, from the
	// config's log-level, which is always silent.
	mihomoLog.SetLevel(mihomoLog.SILENT)
	registerEngine(mihomoEngine{})
	registerEngineVersion("mihomo", func() string { return builtMihomoVersion })
}

// mihomoLogSub and mihomoConnQuit are guarded by mihomoConfigMu.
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

// mihomoHomeDir is guarded by mihomoParseMu.
var mihomoHomeDir string

// geoHome is the folder mihomo is to read GEOSITE/GEOIP files from, where it
// writes cache.db too: the per-connection dir, else xray.location.asset. An
// unusable dir fails the start - proceeding would silently serve the previous
// home's geo data. Never created: the dir is applied inside the LocalSystem
// service, where creating directories on request would hand the
// (unauthenticated) command pipe a filesystem primitive.
func geoHome(optDir string) (string, error) {
	dir := strings.TrimSpace(optDir)
	if dir == "" {
		dir = strings.TrimSpace(os.Getenv(xrayAsset))
	}
	if dir == "" {
		return "", errors.New("no home dir: pass geoAssetsDir, an existing directory the app can write")
	}
	if dir != mihomoHomeDir {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			return "", fmt.Errorf("home dir %q is not an existing directory", dir)
		}
	}
	return dir, nil
}

// useMihomoHome points mihomo at dir. mihomo memoizes geo matchers by list name
// only, so a stale cache would keep serving the previous dir's files.
func useMihomoHome(dir string) {
	if dir == mihomoHomeDir {
		return
	}
	C.SetHomeDir(dir)
	geodata.ClearGeoSiteCache()
	geodata.ClearGeoIPCache()
	mihomoHomeDir = dir
}

func (x *CoreController) HandleMihomoStart(req EngineStartRequest) int32 {
	if x == nil {
		return glitchCoreResultError
	}
	return x.startSession("mihomo", req, mihomoEngine{}.links, x.launchMihomo)
}

func (x *CoreController) HandleMihomoStop() int32 {
	if x == nil {
		return glitchCoreResultError
	}
	return x.stopSession("mihomo")
}

func (x *CoreController) HandleMihomoIsRunning() int32 {
	if x == nil || !x.engaged("mihomo") {
		return glitchCoreResultError
	}
	return glitchCoreResultSuccess
}

// mihomoRun owns one session's use of mihomo's process-wide config.
type mihomoRun struct {
	session *engineSession
	inbound mihomoconfig.Inbound
	bridge  *bridgeSetup
	raw     *mihomoCfg.RawConfig
	// exit names the outbounds the main exit is made of.
	exit    []string
	carried mihomoTraffic
	flows   flowBook
	ingress flowBook
	udp     mihomoUDP
	dns     mihomoDNSRelay
	life    context.Context
	endLife context.CancelFunc
	leave   sync.Once
	// tunFlows takes the flows of the core's tunnel, where that feeds mihomo.
	tunFlows sessionFlows

	ipv6Answers directIPv6Answers

	// home is the geo folder the session's configs are read with, and parsed how
	// many were; guarded by mihomoParseMu.
	home   string
	parsed int
	// config is the last of them, with the resolvers mihomo made of it; guarded
	// by mihomoConfigMu.
	config    *mihomoCfg.Config
	resolvers []resolver.Resolver
}

func newMihomoRun(s *engineSession) *mihomoRun {
	run := &mihomoRun{session: s, exit: mihomoconfig.ProxyNames(s.links)}
	run.life, run.endLife = context.WithCancel(context.Background())
	run.tunFlows = newMihomoFlows(run)
	return run
}

// mihomoRuns is the session whose config mihomo holds, nil for the empty one.
// Guarded by mihomoConfigMu.
var mihomoRuns *mihomoRun

// launchMihomo is mihomo's start: its config first, then what feeds it. The
// caller holds coreMutex.
func (x *CoreController) launchMihomo(s *engineSession, tun *tunCopy) (err error) {
	o := &s.opts
	run := newMihomoRun(s)
	// Inbound: proxyPort>0 = loopback mixed, no TUN. Bridge (when tun2socks is
	// linked; Windows + Android via env) = mihomo's tunnel fed in process by a
	// tun2socks-bridged platform TUN. Else the core's tunnel feeds it.
	switch {
	case o.proxyPort > 0:
		// The intent's resolvers and hosts table serve the names the engine
		// dials; the resolver has no listener and no fake-ip.
		run.inbound = mihomoconfig.Inbound{
			MixedPort: o.proxyPort,
			DNS:       o.dns,
			ProxyUser: o.proxyUser,
			ProxyPass: o.proxyPass,
		}
	case x.mihomoUsesBridge(o.proxyPort):
		run.inbound, run.bridge = mihomoBridgeInbound(&o.dns, o.routing)
	default:
		ownAdapter := tun.fd < 0
		run.inbound = mihomoTunnelInbound(&o.dns, ownAdapter)
		if !ownAdapter {
			// Android cmfa: seed mihomo's system resolver so bootstrap/proxy
			// hostname resolution works (no-op elsewhere).
			seedMihomoSystemDNS(plainDNSServers(o.dns))
		}
		if err := x.claimTunnel(tunnelSpecOf(*o), tun); err != nil {
			return fmt.Errorf("[mihomo] %w", err)
		}
	}

	defer func() {
		if err != nil {
			x.closeTunnelLayer()
			run.close()
		}
	}()
	if err := run.build(); err != nil {
		return fmt.Errorf("[mihomo] %w", err)
	}
	// The proxy-mode listener is bound by the core, never by the executor, so a
	// config applied again leaves it alone.
	proxyInbound := detachProxyInbound(run.config)
	run.begin(x.tunnel)
	if proxyInbound != nil {
		mihomoConfigMu.Lock()
		err := listenProxyInbound(proxyInbound, o.proxyPort)
		mihomoConfigMu.Unlock()
		if err != nil {
			return err
		}
	}
	switch {
	case x.tunnel != nil:
		if err := x.tunnel.open(run.tunFlows); err != nil {
			return fmt.Errorf("[mihomo] %w", err)
		}
	case run.bridge != nil:
		if err := x.mihomoStartBridge(s, run.bridge, o.dns, tun.take()); err != nil {
			return fmt.Errorf("[mihomo] tun2socks bridge: %w", err)
		}
	default:
		log.Printf("[mihomo] Proxy mode: mixed SOCKS/HTTP at 127.0.0.1:%d (no TUN)", o.proxyPort)
	}
	if o.proxyPort <= 0 {
		if err := noteTrafficBlockTunnel(); err != nil {
			return fmt.Errorf("[mihomo] traffic block: %w", err)
		}
	}

	s.run = run
	x.watch(s, run.watches())
	log.Println("[mihomo] started")
	return nil
}

// mihomoTunnelInbound is the inbound of a session the core's tunnel feeds. A
// platform that hands over an fd routes by app itself; on the core's own
// adapter mihomo reads the app behind a flow.
func mihomoTunnelInbound(dns *dnsconfig.Config, ownAdapter bool) mihomoconfig.Inbound {
	if strings.TrimSpace(dns.Mode) == "" {
		dns.Mode = dnsconfig.ModeFakeIP
	}
	if len(dns.NormalizedServers("")) == 0 {
		dns.Servers = []string{dnsconfig.DefaultResolver}
	}
	return mihomoconfig.Inbound{Tun: &mihomoconfig.TunInbound{DNS: *dns, ProcessFirst: ownAdapter}}
}

// build makes the session's first config.
func (r *mihomoRun) build() error {
	o := r.session.opts
	mihomoConfigMu.Lock()
	if mihomoLogSub == nil {
		startMihomoLogBridge()
	}
	mihomoConfigMu.Unlock()
	mihomoParseMu.Lock()
	defer mihomoParseMu.Unlock()
	// Home dir must be set before the config is built: the build looks for the
	// lists' files, and ParseRawConfig loads them for GEOSITE/GEOIP rules. The env
	// snapshot/restore runs here too, or geoHome's env fallback would inherit a
	// previous xray session's override.
	applyGeoAssetsDir(o.geoAssetsDir)
	var err error
	if r.home, err = geoHome(o.geoAssetsDir); err != nil {
		return err
	}
	useMihomoHome(r.home)
	r.raw, err = mihomoconfig.BuildRawConfig(r.session.links, r.inbound,
		mihomoconfig.Options{Strategy: o.strategy, DisableSniffing: !o.sniffing, ProbeURL: o.probeURL, Fingerprint: o.fingerprint, HopResolver: hopResolver(o.dns)}, o.routing)
	if err == nil {
		r.config, err = r.parse()
	}
	if err != nil {
		return fmt.Errorf("config build: %w", err)
	}
	if r.bridge != nil {
		r.bridge.adoptDirectBlocks(r.config, o.routing)
	}
	return nil
}

// parse makes the session's config, the first or another with outbounds of its
// own. The caller holds mihomoParseMu.
func (r *mihomoRun) parse() (*mihomoCfg.Config, error) {
	useMihomoHome(r.home)
	// The parser writes into the settings it is given.
	settings := *r.raw
	cfg, err := mihomoCfg.ParseRawConfig(&settings)
	if err != nil {
		return nil, err
	}
	r.parsed++
	r.followOutbounds(cfg)
	if r.inbound.Tun != nil && r.bridge == nil {
		if err := r.bindDNS(cfg); err != nil {
			closeMihomoOutbounds(cfg.Proxies, cfg.Providers)
			return nil, err
		}
	}
	return cfg, nil
}

// begin has mihomo run the session's config in place of whatever it runs. t is
// nil where the core's tunnel does not feed it.
func (r *mihomoRun) begin(t *tunnel) {
	mihomoConfigMu.Lock()
	defer mihomoConfigMu.Unlock()
	if t != nil {
		dialMihomoBesideTunnel(t)
	}
	log.Println("[mihomo] applying config")
	started := time.Now()
	mihomoGate.shut()
	r.apply(true)
	mihomoGate.open()
	mihomoRuns = r
	if mihomoConnQuit == nil {
		startMihomoConnInspector()
	}
	logTunStep("mihomo config applied", started)
}

// apply has mihomo run the config parsed last. The caller holds mihomoConfigMu.
func (r *mihomoRun) apply(force bool) {
	r.guardUDP()
	applyMihomoConfig(r.config, r.inbound, r.bridge != nil, r.session.opts.routing, force)
	r.observeIPv6Answers()
	r.resolvers = []resolver.Resolver{resolver.DefaultResolver, resolver.ProxyServerHostResolver, resolver.DirectHostResolver}
}

func (r *mihomoRun) traffic() (rx, tx uint64) { return r.carried.proxied() }

func (r *mihomoRun) close() {
	r.leave.Do(func() {
		r.udp.seal()
		r.endLife()
		r.dns.pause()
		r.ingress.end(everyFlow)
		r.flows.end(everyFlow)
		r.ingress.waitClosed()
		r.udp.wait()
		mihomoConfigMu.Lock()
		switch mihomoRuns {
		case r:
			emptyMihomo()
		case nil: // the session never began
			stopMihomoLogBridge()
		}
		config, resolvers := r.config, r.resolvers
		mihomoConfigMu.Unlock()
		if config != nil {
			closeMihomoOutbounds(config.Proxies, config.Providers)
		}
		resetResolvers(resolvers)
	})
}

func (r *mihomoRun) watches() sessionWatches {
	o := r.session.opts
	return sessionWatches{
		selectServer: r.session.initMihomoServerState,
		echo: ipResolveConfig{
			enabled:             o.resolveIP,
			urlV4:               o.ipEchoV4,
			urlV6:               o.ipEchoV6,
			skipV6:              o.dns.DisableIPv6,
			dial:                r.session.mihomoTunnelDial(mihomoconfig.Target(r.session.links)),
			localNetworksDirect: o.routing.LocalNetworks,
			routing:             o.routing,
			directInterface:     r.inbound.Interface,
			hasRouting:          true,
			answerIsDirect:      r.directIPv6AnswerLookup(),
		},
		link: livenessParams{
			engine:  "mihomo",
			timings: o.liveness,
			traffic: counted(r.carried.byExit),
			probe:   tunnelProber(r.session.mihomoProbeDial(r.inbound), o.probeURL),
			reset:   r.resetConnections,
		},
	}
}

// mihomoTunnelDial dials inside mihomo's tunnel, so the core's own probes need
// no loopback listener: proxy "" follows the rules like user traffic, a proxy
// name pins the flow to that proxy or group ahead of every rule; the liveness
// probe and the exit echo are pinned. The dial refuses once the session is
// over: mihomo's tunnel outlives the session, and its outbounds by then are
// another's.
//
// A pinned proxy is dialled directly rather than through the tunnel's handler,
// which retries a failed dial ten times with a growing pause: a probe against
// an exit that refuses at once would reach it ten times for one answer.
func (s *engineSession) mihomoTunnelDial(proxy string) tunnelDialFunc {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		if s.over.Load() {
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
func (s *engineSession) initMihomoServerState() {
	servers := serverinfo.FromLinks(s.links)
	names := mihomoconfig.ProxyNames(s.links)
	if len(servers) == 0 || len(servers) != len(names) {
		return
	}
	sel := serverinfo.Selection{Engine: "mihomo", Total: len(servers), Servers: servers}
	if len(servers) == 1 {
		sel.Selected = &servers[0]
		s.setServerSelection(&sel)
		return
	}
	strat, ok := mihomoconfig.NormalizeStrategy(s.opts.strategy)
	if !ok {
		strat = s.opts.strategy
	}
	sel.Strategy = strat
	s.setServerSelection(&sel)
	if strat != "url-test" && strat != "fallback" {
		return
	}
	nameIdx := make(map[string]int, len(names))
	for i, n := range names {
		nameIdx[n] = i
	}
	s.startSelectionWatch(sel, func() int {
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

// mihomoTeardownConfig refuses what still arrives. Without a rule mihomo sends
// a flow direct, and one let in before a stop can meet its rules after it.
const mihomoTeardownConfig = "{log-level: silent, rules: ['MATCH,REJECT']}"

// emptyMihomo has mihomo run nothing. The caller holds mihomoConfigMu and has
// closed the tunnel, or turned its flows to another session.
func emptyMihomo() {
	// The listeners close first, so the resolver stands until no packet can
	// arrive: a query between the two would otherwise be answered by mihomo's
	// system client, plain.
	started := time.Now()
	closeProxyInbound()
	executor.Shutdown()
	logTunStep("mihomo listeners shut down", started)
	forgetMihomoTunnel()
	mihomoDirectLookup.set(nil)
	if empty, err := mihomoCfg.Parse([]byte(mihomoTeardownConfig)); err == nil {
		started := time.Now()
		mihomoGate.shut()
		executor.ApplyConfig(empty, true)
		mihomoGate.open()
		logTunStep("mihomo empty config applied", started)
	}
	mihomoRuns = nil
	stopMihomoLogBridge()
	stopMihomoConnInspector()
}
