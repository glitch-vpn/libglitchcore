//go:build !no_xray

package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/xtls/xray-core/app/proxyman"
	xrayOutbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

func (xrayEngine) ownTrafficAdapter() ownTrafficAdapter {
	return ownTrafficAdapter{
		host: pinger.XrayCandidateHost, open: openXrayOwnTrafficCandidate, probe: openXrayOwnTrafficProbe,
	}
}

func openXrayOwnTrafficProbe(route ownTrafficRoute, link string) (*pinger.Dialer, error) {
	host, err := pinger.XrayCandidateHost(owntraffic.Candidate{Engine: "xray", Link: link})
	if err != nil {
		return nil, err
	}
	_, isLiteral, litErr := owntraffic.ServerLiteralEndpoint(host)
	if litErr != nil {
		return nil, litErr
	}
	if !isLiteral {
		if route.session == nil {
			return nil, owntraffic.Unsupported
		}
		if route.policy.Kind == owntraffic.UnavailableWay {
			return nil, route.policy.Reason
		}
	}
	dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return route.dialXrayServer(ctx, target, network, addr, owntraffic.Path{})
		}
	})
	if err != nil {
		return nil, err
	}
	if route.session != nil {
		bindXrayProbeLifetime(dialer, route.session)
	}
	return dialer, nil
}

func bindXrayProbeLifetime(dialer *pinger.Dialer, session *owntraffic.Session) {
	release := sync.OnceFunc(dialer.Release)
	stop := context.AfterFunc(session.Context(), release)
	dialer.Release = func() {
		stop()
		release()
	}
}

var verifyXrayOwnTrafficPath = func(ctx context.Context, resolver owntraffic.DNS, dial owntraffic.Dial) error {
	return resolver.VerifyPath(ctx, dial)
}

func openXrayOwnTrafficCandidate(ctx context.Context, session *owntraffic.Session, p owntraffic.Policy, c owntraffic.Candidate, previous owntraffic.Path, endpoint owntraffic.Endpoint) (owntraffic.Path, error) {
	if p.DNS == nil {
		return owntraffic.Path{}, owntraffic.NoEligibleRoute
	}
	dialer, err := pinger.OpenXrayManagedDialer(c.Link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" && network != "udp" {
				return nil, owntraffic.Unsupported
			}
			if lit, isLiteral, litErr := owntraffic.ServerLiteralEndpoint(target.Host); litErr != nil {
				return nil, litErr
			} else if isLiteral {
				return xraydialer.DialChecked(ctx, lit, network, addr, previous.Dial)
			}
			checked, err := session.CurrentEndpoint(ctx, endpoint)
			if err != nil {
				return nil, err
			}
			conn, err := xraydialer.DialChecked(ctx, checked, network, addr, previous.Dial)
			if !errors.Is(err, owntraffic.Unavailable) || !xraydialer.AllowEndpointRetry(ctx) || checked.KeepForGeneration() {
				return conn, err
			}
			checked, err = session.RetryEndpoint(ctx, checked)
			if err != nil {
				return nil, err
			}
			return xraydialer.DialChecked(ctx, checked, network, addr, previous.Dial)
		}
	})
	if err != nil {
		return owntraffic.Path{}, err
	}
	bindXrayProbeLifetime(dialer, session)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if session.Context().Err() != nil {
			return nil, owntraffic.Stale
		}
		if network != "tcp" {
			return nil, owntraffic.Unsupported
		}
		if _, err := netip.ParseAddrPort(addr); err != nil {
			return nil, owntraffic.AddressRejected
		}
		return dialer.Dial(ctx, network, addr)
	}
	if err := verifyXrayOwnTrafficPath(ctx, *p.DNS, dial); err != nil {
		dialer.Release()
		if reason := owntraffic.Reason(err); reason != owntraffic.Destination {
			return owntraffic.Path{}, reason
		}
		return owntraffic.Path{}, owntraffic.Unavailable
	}
	id := sha256.Sum256(fmt.Appendf(nil, "%q|%q", previous.ID, c.Link))
	return owntraffic.Path{ID: fmt.Sprintf("xray:%x", id), Dial: dial, Release: dialer.Release}, nil
}

type xrayManagedSession struct {
	instance atomic.Pointer[xrayCore.Instance]
	tags     []string
	release  func()
}

func (s *xrayManagedSession) attach(inst *xrayCore.Instance) error {
	if len(s.tags) != 0 {
		manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
		if !ok {
			return errors.New("xray instance has no outbound manager")
		}
		ctx := context.Background()
		for _, tag := range s.tags {
			handler, ok := manager.GetHandler(tag).(*xrayOutbound.Handler)
			if !ok {
				continue
			}
			settings, err := handler.SenderSettings().GetInstance()
			if err != nil {
				return err
			}
			sender, ok := settings.(*proxyman.SenderConfig)
			if !ok {
				return errors.New("xray outbound has no sender settings")
			}
			m := sender.MultiplexSettings
			if m == nil || !m.Enabled || m.Concurrency < 0 && m.XudpConcurrency <= 0 {
				continue
			}
			wrapped := &managedMuxHandler{Handler: handler, settings: m}
			if err := manager.RemoveHandler(ctx, tag); err != nil {
				return err
			}
			if err := manager.AddHandler(ctx, wrapped); err != nil {
				_ = wrapped.Close()
				return err
			}
		}
	}
	s.instance.Store(inst)
	return nil
}

type managedMuxHandler struct {
	*xrayOutbound.Handler
	settings *proxyman.MultiplexingConfig
	tcp, udp managedMuxWorkers
}

func (h *managedMuxHandler) Dispatch(ctx context.Context, link *transport.Link) {
	obs := session.OutboundsFromContext(ctx)
	ob := obs[len(obs)-1]
	dest := ob.Target
	pool, concurrency := &h.tcp, h.settings.Concurrency
	if dest.Network == xrayNet.Network_UDP {
		if dest.Port == 443 && (h.settings.XudpProxyUDP443 == "reject" || h.settings.XudpProxyUDP443 == "skip") || h.settings.XudpConcurrency < 0 {
			h.Handler.Dispatch(ctx, link)
			return
		}
		if h.settings.XudpConcurrency > 0 {
			pool, concurrency = &h.udp, h.settings.XudpConcurrency
		}
	}
	if concurrency < 0 {
		h.Handler.Dispatch(ctx, link)
		return
	}
	if concurrency == 0 {
		concurrency = 8
	}
	if dest.Network == xrayNet.Network_UDP && ob.OriginalTarget.Address != nil && ob.OriginalTarget.Address != dest.Address {
		link = &transport.Link{
			Reader: &buf.EndpointOverrideReader{Reader: link.Reader, Dest: dest.Address, OriginalDest: ob.OriginalTarget.Address},
			Writer: &buf.EndpointOverrideWriter{Writer: link.Writer, Dest: dest.Address, OriginalDest: ob.OriginalTarget.Address},
		}
	}
	node, _ := dialAttribution(ctx)
	// Match xray's retry when concurrent dispatches fill the same worker.
	for range 16 {
		worker, err := pool.pick(node, h.Handler, uint32(concurrency))
		if err != nil {
			break
		}
		if worker.Dispatch(ctx, link) {
			worker.dependency.trackLookup(node)
			return
		}
	}
	session.SubmitOutboundErrorToOriginator(ctx, owntraffic.Unavailable)
	common.Interrupt(link.Reader)
	common.Interrupt(link.Writer)
}

func (h *managedMuxHandler) Close() error {
	h.tcp.close()
	h.udp.close()
	return h.Handler.Close()
}

type managedMuxWorkers struct {
	mu      sync.Mutex
	closed  bool
	workers []managedMuxWorker
}

type managedMuxWorker struct {
	*mux.ClientWorker
	dependency *muxDialDependency
}

type muxDialDependency struct {
	mu      sync.Mutex
	waits   []*muxResolutionWait
	lookups []*resolvingNode
}

type muxResolutionWait struct {
	resolution <-chan struct{}
	aborts     func(*resolvingNode) bool
}

func (d *muxDialDependency) canCarry(node *resolvingNode) bool {
	if node == nil {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for n := node; n != nil; n = n.parent {
		if !n.guard.done.Load() && slices.ContainsFunc(d.waits, func(w *muxResolutionWait) bool {
			return n.matchesResolution(w.resolution)
		}) {
			return false
		}
	}
	return true
}

func (d *muxDialDependency) trackLookup(node *resolvingNode) {
	if node == nil || node.guard.done.Load() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, wait := range d.waits {
		if wait.aborts != nil && wait.aborts(node) {
			return
		}
	}
	d.lookups = slices.DeleteFunc(d.lookups, func(n *resolvingNode) bool { return n.guard.done.Load() })
	if !slices.Contains(d.lookups, node) {
		d.lookups = append(d.lookups, node)
	}
}

// A mux stream and the worker's socket can reach each other in either order.
func (d *muxDialDependency) waitOn(wait *muxResolutionWait) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if wait.aborts != nil && slices.ContainsFunc(d.lookups, wait.aborts) {
		return false
	}
	d.waits = append(d.waits, wait)
	return true
}

func (d *muxDialDependency) resolved(wait *muxResolutionWait) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.waits = slices.DeleteFunc(d.waits, func(w *muxResolutionWait) bool { return w == wait })
}

func (p *managedMuxWorkers) pick(node *resolvingNode, handler *xrayOutbound.Handler, concurrency uint32) (managedMuxWorker, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return managedMuxWorker{}, owntraffic.Stale
	}
	p.workers = slices.DeleteFunc(p.workers, func(w managedMuxWorker) bool { return w.Closed() })
	for idx, worker := range p.workers {
		if !worker.IsFull() && worker.dependency.canCarry(node) {
			last := len(p.workers) - 1
			p.workers[idx], p.workers[last] = p.workers[last], p.workers[idx]
			return worker, nil
		}
	}
	dependency := &muxDialDependency{}
	// Xray's factory starts the worker from Background, without its initiating flow.
	factory := mux.DialingWorkerFactory{
		Proxy:  muxWorkerProxy{Outbound: handler.GetOutbound(), attribution: muxAttribution{node, dependency}},
		Dialer: handler, Strategy: mux.ClientStrategy{MaxConcurrency: concurrency, MaxConnection: 128},
	}
	client, err := factory.Create()
	worker := managedMuxWorker{client, dependency}
	if err == nil {
		p.workers = append(p.workers, worker)
	}
	return worker, err
}

func (p *managedMuxWorkers) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, worker := range p.workers {
		_ = worker.Close()
	}
	p.workers = nil
}

type muxWorkerProxy struct {
	proxy.Outbound
	attribution muxAttribution
}

func (p muxWorkerProxy) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	ctx = xraydialer.WithRecursionGuard(ctx, p.attribution)
	ctx, finish := xraydialer.TrackFlow(ctx)
	defer finish()
	return p.Outbound.Process(ctx, link, dialer)
}

var chainHopID atomic.Uint64

func bindXrayManagedSession(res *xrayconfig.BuildResult, route func() ownTrafficRoute) (*xrayManagedSession, error) {
	managed := &xrayManagedSession{}
	release, failures, err := xraydialer.BindManagedSockets(res, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
		var order chainAddressOrder
		var hopID string
		if target.Via != "" {
			hopID = fmt.Sprintf("chain:%d:%s", chainHopID.Add(1), target.Via)
		}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			r := route()
			inst := managed.instance.Load()
			var previous owntraffic.Path
			if target.Via != "" {
				if inst == nil {
					return nil, owntraffic.Stale
				}
				previous = owntraffic.Path{
					ID: hopID,
					Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
						if network != "tcp" && network != "udp" {
							return nil, owntraffic.Unsupported
						}
						return xraydialer.DialManaged(ctx, inst, target.Via, network, addr)
					},
				}
				ctx = context.WithValue(ctx, chainAddressOrderKey{}, &order)
			}
			ctx = context.WithValue(ctx, managedOutboundContextKey{}, inst)
			return r.dialXrayServer(ctx, target, network, addr, previous)
		}
	})
	if err != nil {
		return nil, err
	}
	for tag := range res.ServerDials {
		if _, failed := failures[tag]; !failed {
			managed.tags = append(managed.tags, tag)
		}
	}
	var firstExitFailure error
	managedExits := 0
	for _, tag := range res.OutboundTags {
		if ferr, failed := failures[tag]; failed {
			if firstExitFailure == nil {
				firstExitFailure = owntraffic.Reason(ferr)
			}
			continue
		}
		managedExits++
	}
	if len(res.OutboundTags) > 0 && managedExits == 0 {
		release()
		return nil, firstExitFailure
	}
	if res.Config.RouterConfig != nil {
		for _, bal := range res.Config.RouterConfig.Balancers {
			if _, failed := failures[bal.FallbackTag]; !failed {
				continue
			}
			if replacement := firstUsableBalancerMember(res.Config.OutboundConfigs, bal.Selectors, failures); replacement != "" {
				bal.FallbackTag = replacement
			}
		}
	}
	for _, ob := range res.Config.OutboundConfigs {
		if ferr, failed := failures[ob.Tag]; failed {
			logfmt.Warnf("[Xray] outbound %s cannot be managed: %v", ob.Tag, owntraffic.Reason(ferr))
		}
	}
	managed.release = sync.OnceFunc(func() {
		managed.instance.Store(nil)
		release()
	})
	return managed, nil
}

func firstUsableBalancerMember(outbounds []xrayConf.OutboundDetourConfig, selectors []string, failures map[string]error) string {
	for _, ob := range outbounds {
		if _, failed := failures[ob.Tag]; failed {
			continue
		}
		for _, prefix := range selectors {
			if prefix != "" && strings.HasPrefix(ob.Tag, prefix) {
				return ob.Tag
			}
		}
	}
	return ""
}

type chainAddressOrderKey struct{}

type chainAddressOrder struct {
	mu      sync.Mutex
	session *owntraffic.Session
	address netip.Addr
}

func (o *chainAddressOrder) failed(session *owntraffic.Session, addr string) {
	endpoint, err := netip.ParseAddrPort(addr)
	if err != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if session != nil && session.Context().Err() == nil {
		o.session, o.address = session, endpoint.Addr()
	}
}

func (o *chainAddressOrder) preferNext(session *owntraffic.Session, endpoint owntraffic.Endpoint) owntraffic.Endpoint {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.session != session {
		return endpoint
	}
	if i := slices.Index(endpoint.Addresses, o.address); i >= 0 && len(endpoint.Addresses) > 1 {
		next := (i + 1) % len(endpoint.Addresses)
		endpoint.Addresses = append(slices.Clone(endpoint.Addresses[next:]), endpoint.Addresses[:next]...)
	}
	return endpoint
}

type chainConn struct {
	net.Conn
	failed   func()
	received atomic.Bool
}

func (c *chainConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	// A lazy hop can fail on its first read; never replay application bytes.
	if !c.received.Swap(true) && n == 0 && err != nil &&
		(owntraffic.Reason(err) == owntraffic.Unavailable || owntraffic.Reason(err) == owntraffic.Destination) {
		c.failed()
	}
	return n, err
}

type resolvingGuard struct {
	resolution <-chan struct{}
	parent     *resolvingNode
	recursed   atomic.Bool
	done       atomic.Bool
	mu         sync.Mutex
	cancels    []context.CancelFunc
}

func (g *resolvingGuard) addCancel(cancel context.CancelFunc) {
	g.mu.Lock()
	recursed := g.recursed.Load()
	if !recursed && !g.done.Load() {
		g.cancels = append(g.cancels, cancel)
	}
	g.mu.Unlock()
	if recursed {
		cancel()
	}
}

func (g *resolvingGuard) abort() bool {
	g.mu.Lock()
	if g.done.Load() {
		g.mu.Unlock()
		return false
	}
	g.recursed.Store(true)
	cancels := g.cancels
	g.cancels = nil
	g.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	return true
}

type managedOutboundContextKey struct{}

type resolvingOutbound struct {
	inst weak.Pointer[xrayCore.Instance]
	tag  string
}

type resolvingNode struct {
	session weak.Pointer[owntraffic.Session]
	host    string
	guard   *resolvingGuard
	lookup  <-chan struct{}
	parent  *resolvingNode
	mu      sync.Mutex
	dials   []resolvingOutbound
}

func (n *resolvingNode) matchesResolution(id <-chan struct{}) bool {
	if id == nil || id != n.lookup && id != n.guard.resolution {
		return false
	}
	select {
	case <-id:
		return false
	default:
		return true
	}
}

type muxAttribution struct {
	node       *resolvingNode
	dependency *muxDialDependency
}

func dialAttribution(ctx context.Context) (*resolvingNode, *muxDialDependency) {
	switch a := xraydialer.RecursionGuard(ctx).(type) {
	case *resolvingNode:
		return a, nil
	case muxAttribution:
		return a.node, a.dependency
	default:
		return nil, nil
	}
}

func withResolvingGuard(ctx context.Context, session *owntraffic.Session, host string, guard *resolvingGuard) context.Context {
	parent, _ := dialAttribution(ctx)
	if parent == nil {
		parent = guard.parent
	}
	node := &resolvingNode{
		session: weak.Make(session), host: host, guard: guard, parent: parent, lookup: owntraffic.LookupCompletion(ctx),
	}
	ctx = xraydialer.WithRecursionGuard(ctx, node)
	return xraydialer.WithOutboundDialObserver(ctx, func(inst *xrayCore.Instance, tag string) {
		node.mu.Lock()
		defer node.mu.Unlock()
		ob := resolvingOutbound{inst: weak.Make(inst), tag: tag}
		if !guard.done.Load() && !slices.Contains(node.dials, ob) {
			node.dials = append(node.dials, ob)
		}
	})
}

func (g *resolvingGuard) finish() {
	g.mu.Lock()
	g.done.Store(true)
	g.cancels = nil
	g.mu.Unlock()
}

func selfRecursionGuard(node *resolvingNode, session *owntraffic.Session, inst *xrayCore.Instance, tag, host string, resolution <-chan struct{}) *resolvingGuard {
	if node == nil || session == nil || inst == nil || tag == "" {
		return nil
	}
	outbound := resolvingOutbound{inst: weak.Make(inst), tag: tag}
	sessionRef := weak.Make(session)
	for ; node != nil; node = node.parent {
		if node.guard.done.Load() || !node.matchesResolution(resolution) || node.session != sessionRef || !owntraffic.SameHost(node.host, host) {
			continue
		}
		node.mu.Lock()
		matches := slices.Contains(node.dials, outbound)
		node.mu.Unlock()
		if matches {
			return node.guard
		}
	}
	return nil
}

func wrapActiveServerGuard(path owntraffic.Path, session *owntraffic.Session, host string, guard *resolvingGuard) owntraffic.Path {
	if path.Dial != nil {
		dial := path.Dial
		path.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if guard.recursed.Load() {
				return nil, owntraffic.Unavailable
			}
			dialCtx, cancel := context.WithCancel(withResolvingGuard(ctx, session, host, guard))
			guard.addCancel(cancel)
			conn, err := dial(dialCtx, network, addr)
			if err != nil {
				cancel()
				return nil, err
			}
			closeConn := sync.OnceValue(conn.Close)
			// A recursion check can cancel the lookup while holding the cache lock.
			stop := context.AfterFunc(dialCtx, func() { _ = closeConn() })
			return &activeResolverConn{Conn: conn, close: func() error {
				stop()
				cancel()
				return closeConn()
			}}, nil
		}
	}
	if path.Lookup != nil {
		lookup := path.Lookup
		path.Lookup = func(ctx context.Context, name string, family owntraffic.Family) (owntraffic.Answers, error) {
			if guard.recursed.Load() {
				return owntraffic.Answers{}, owntraffic.Unavailable
			}
			lookupCtx, cancel := context.WithCancel(withResolvingGuard(ctx, session, host, guard))
			guard.addCancel(cancel)
			defer cancel()
			return lookup(lookupCtx, name, family)
		}
	}
	return path
}

type activeResolverConn struct {
	net.Conn
	close func() error
}

func (c *activeResolverConn) Close() error { return c.close() }

func matchesXrayCandidate(c owntraffic.Candidate, target xrayconfig.ServerDialTarget) bool {
	return c.Engine == "xray" && strings.TrimSpace(c.Link) == strings.TrimSpace(target.Link)
}

func serverCacheKey(p owntraffic.Policy, target xrayconfig.ServerDialTarget) string {
	data, _ := json.Marshal(p)
	link := ""
	for _, c := range p.Candidates {
		if matchesXrayCandidate(c, target) {
			link = strings.TrimSpace(target.Link)
			break
		}
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%s|%q|%q", data, link, target.Via))
	return fmt.Sprintf("server:%x", sum)
}

func (r ownTrafficRoute) dialXrayServer(ctx context.Context, target xrayconfig.ServerDialTarget, network, addr string, previous owntraffic.Path) (net.Conn, error) {
	literalEndpoint, isLiteral, litErr := owntraffic.ServerLiteralEndpoint(target.Host)
	if litErr != nil {
		return nil, litErr
	}
	needsLookup := !isLiteral && target.Via == ""
	if needsLookup {
		if r.session == nil {
			return nil, owntraffic.Unsupported
		}
		if r.policy.Kind == owntraffic.UnavailableWay {
			return nil, r.policy.Reason
		}
	}
	budgetDeadline := time.Now().Add(owntraffic.SetupBudget)
	if existing, ok := ctx.Deadline(); ok && existing.Before(budgetDeadline) {
		budgetDeadline = existing
	}
	ctx, cancel := context.WithCancelCause(ctx)
	budget := time.AfterFunc(max(0, time.Until(budgetDeadline)), func() { cancel(owntraffic.Unavailable) })
	retire := func() bool { return true }
	if needsLookup && r.session != nil {
		retire = context.AfterFunc(r.session.Context(), func() { cancel(owntraffic.Stale) })
	}
	connected := false
	defer func() {
		budget.Stop()
		retire()
		if !connected {
			cancel(nil)
		}
	}()
	if needsLookup && r.session.Context().Err() != nil {
		return nil, owntraffic.Stale
	}
	var physical owntraffic.Path
	releasePhysical := func() {}
	if previous.Dial == nil {
		if target.Via != "" || r.backend.Physical == nil {
			return nil, owntraffic.Unsupported
		}
		var err error
		physical, err = r.backend.Physical(ctx)
		if err != nil {
			if physical.Release != nil {
				physical.Release()
			}
			return nil, err
		}
		if physical.Release != nil {
			releasePhysical = physical.Release
		}
		previous = physical
		if physical.ID == "" || previous.Dial == nil {
			releasePhysical()
			return nil, owntraffic.Unsupported
		}
	}
	defer func() {
		if !connected {
			releasePhysical()
		}
	}()
	// Send named later chain hops as names so the previous hop's server resolves them.
	if !isLiteral && target.Via != "" {
		if network != "tcp" && network != "udp" {
			return nil, owntraffic.Unsupported
		}
		host, portText, splitErr := net.SplitHostPort(addr)
		port, portErr := strconv.Atoi(portText)
		if splitErr != nil || portErr != nil || port <= 0 || port > 65535 || !owntraffic.SameHost(host, target.Host) {
			return nil, owntraffic.AddressRejected
		}
		conn, err := previous.Dial(ctx, network, net.JoinHostPort(target.Host, portText))
		if err != nil {
			return nil, err
		}
		if !budget.Stop() {
			conn.Close()
			return nil, owntraffic.Unavailable
		}
		if ctx.Err() != nil {
			conn.Close()
			return nil, owntraffic.Reason(context.Cause(ctx))
		}
		connected = true
		return &xrayDialConn{Conn: conn, release: func() {
			releasePhysical()
			cancel(nil)
		}}, nil
	}
	var endpoint owntraffic.Endpoint
	var forget func()
	var cachedHit bool
	if isLiteral {
		endpoint = literalEndpoint
	} else {
		resolveCtx, cancelResolve := context.WithDeadlineCause(ctx, budgetDeadline, owntraffic.Unavailable)
		defer cancelResolve()
		var releaseResolver func()
		var err error
		endpoint, forget, releaseResolver, cachedHit, err = r.resolveXrayServer(resolveCtx, target, physical, previous)
		if releaseResolver != nil {
			defer releaseResolver()
		}
		if err != nil {
			return nil, err
		}
	}
	order, _ := ctx.Value(chainAddressOrderKey{}).(*chainAddressOrder)
	dialPeer := previous.Dial
	if order != nil {
		base := dialPeer
		dialPeer = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := base(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &chainConn{Conn: conn, failed: func() { order.failed(r.session, addr) }}, nil
		}
	}
	dialEndpoint := func(ep owntraffic.Endpoint) (net.Conn, error) {
		if order != nil {
			ep = order.preferNext(r.session, ep)
		}
		return xraydialer.DialChecked(ctx, ep, network, addr, dialPeer)
	}
	conn, err := dialEndpoint(endpoint)
	if needsLookup && errors.Is(err, owntraffic.Unavailable) && !endpoint.KeepForGeneration() {
		if cachedHit {
			if forget != nil {
				forget()
			}
			retryCtx, cancelRetry := context.WithDeadlineCause(ctx, budgetDeadline, owntraffic.Unavailable)
			defer cancelRetry()
			refreshed, _, releaseFresh, _, rerr := r.resolveXrayServer(retryCtx, target, physical, previous)
			if releaseFresh != nil {
				defer releaseFresh()
			}
			if rerr == nil {
				conn, err = dialEndpoint(refreshed)
			} else {
				err = rerr
			}
		} else {
			if forget != nil {
				forget()
			}
			refreshed, rerr := r.session.RetryEndpoint(ctx, endpoint)
			if rerr == nil {
				if target.Via == "" && forget != nil {
					r.session.StoreCached(serverCacheKey(r.policy, target), target.Host, refreshed)
				}
				conn, err = dialEndpoint(refreshed)
			} else {
				err = rerr
			}
		}
	}
	if needsLookup && r.session.Context().Err() != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, owntraffic.Stale
	}
	if err != nil {
		return nil, err
	}
	if !budget.Stop() {
		conn.Close()
		return nil, owntraffic.Unavailable
	}
	if needsLookup && !retire() {
		conn.Close()
		return nil, owntraffic.Stale
	}
	if ctx.Err() != nil {
		conn.Close()
		return nil, owntraffic.Reason(context.Cause(ctx))
	}
	connected = true
	return &xrayDialConn{Conn: conn, release: func() {
		releasePhysical()
		cancel(nil)
	}}, nil
}

func (r ownTrafficRoute) resolveXrayServer(ctx context.Context, target xrayconfig.ServerDialTarget, physical, previous owntraffic.Path) (owntraffic.Endpoint, func(), func(), bool, error) {
	scope := owntraffic.Scope{Owner: r.policy.Scope, AllowServer: true}
	if physical.ID != "" && r.backend.ActiveServer == nil && r.policy.Kind == owntraffic.Server && len(r.policy.Candidates) == 1 {
		candidate := r.policy.Candidates[0]
		if matchesXrayCandidate(candidate, target) {
			endpoint, err := r.policy.ResolveFirstHop(ctx, r.session, physical, candidate, target.Host)
			if !errors.Is(err, owntraffic.BootstrapRefused) {
				return endpoint, nil, nil, false, err
			}
		}
	}
	inst, _ := ctx.Value(managedOutboundContextKey{}).(*xrayCore.Instance)
	node, muxDependency := dialAttribution(ctx)
	watchResolution := func(resolution <-chan struct{}, cancelWait func()) (func(), error) {
		aborts := func(node *resolvingNode) bool {
			guard := selfRecursionGuard(node, r.session, inst, target.Tag, target.Host, resolution)
			if guard == nil {
				return false
			}
			if cancelWait != nil {
				cancelWait()
				return true
			}
			return guard.abort()
		}
		if aborts(node) {
			return nil, owntraffic.Unavailable
		}
		if muxDependency != nil {
			wait := &muxResolutionWait{resolution: resolution, aborts: aborts}
			if !muxDependency.waitOn(wait) {
				return nil, owntraffic.Unavailable
			}
			return func() { muxDependency.resolved(wait) }, nil
		}
		return nil, nil
	}
	var leaveJoin func()
	defer func() {
		if leaveJoin != nil {
			leaveJoin()
		}
	}()
	checkJoin := func(resolution <-chan struct{}) (err error) {
		leaveJoin, err = watchResolution(resolution, nil)
		return err
	}
	return r.session.ResolveCachedWithJoinCheck(ctx, serverCacheKey(r.policy, target), target.Host, checkJoin, func(work context.Context, resolution <-chan struct{}) (owntraffic.Endpoint, func(), error) {
		if muxDependency != nil {
			wait := &muxResolutionWait{resolution: resolution}
			muxDependency.waitOn(wait)
			defer muxDependency.resolved(wait)
		}
		guard := resolvingGuard{resolution: resolution, parent: node}
		work, cancelWork := context.WithCancelCause(work)
		defer cancelWork(nil)
		guard.addCancel(func() { cancelWork(owntraffic.Unavailable) })
		route := r
		defer guard.finish()
		if route.backend.ActiveServer != nil {
			baseActive := route.backend.ActiveServer
			route.backend.ActiveServer = func(actx context.Context, p owntraffic.Policy) (owntraffic.Path, bool) {
				path, ok := baseActive(actx, p)
				if !ok {
					return path, false
				}
				return wrapActiveServerGuard(path, r.session, target.Host, &guard), true
			}
		}
		path, err := route.open(work)
		if err != nil {
			return owntraffic.Endpoint{}, nil, err
		}
		for _, candidate := range r.policy.Candidates {
			if matchesXrayCandidate(candidate, target) {
				if checked, ok := path.ServerEndpoint(candidate, target.Host); ok {
					endpoint, err := r.session.CurrentEndpoint(work, checked)
					if err != nil {
						if path.Release != nil {
							path.Release()
						}
						return owntraffic.Endpoint{}, nil, err
					}
					return endpoint, path.Release, nil
				}
			}
		}
		endpoint, err := r.session.ResolveWithWaitCheck(work, path, scope, target.Host, owntraffic.AnyFamily, watchResolution)
		if err != nil {
			if path.Release != nil {
				path.Release()
			}
			return owntraffic.Endpoint{}, nil, err
		}
		return endpoint, path.Release, nil
	})
}
