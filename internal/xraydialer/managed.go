//go:build !no_xray

package xraydialer

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayCtx "github.com/xtls/xray-core/common/ctx"
	xrayNet "github.com/xtls/xray-core/common/net"
	xraySession "github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	managedSocketPrefix      = "glitch-own-traffic:"
	defaultDialCheckedBudget = 15 * time.Second
)

var (
	managedSocketID       atomic.Uint64
	managedSockets        sync.Map
	managedSocketsEnabled atomic.Bool
	flowTrackers          sync.Map
)

func ManagedSocketsEnabled() bool { return managedSocketsEnabled.Load() }

// OpenManagedSocketCount reports the number of currently open managed sockets.
func OpenManagedSocketCount() int {
	total := 0
	managedSockets.Range(func(_, v any) bool {
		s := v.(*managedSocket)
		s.mu.Lock()
		total += len(s.conns)
		s.mu.Unlock()
		return true
	})
	return total
}

var (
	managedDialerMu      sync.Mutex
	managedDialerPerm    bool
	managedDialerTestRef int
)

// EnableManagedSockets must run during initialization, before xray can dial.
var EnableManagedSockets = sync.OnceFunc(func() {
	managedDialerMu.Lock()
	managedDialerPerm = true
	internet.UseAlternativeSystemDialer(&managedSystemDialer{})
	managedSocketsEnabled.Store(true)
	managedDialerMu.Unlock()
})

// EnableManagedSocketsForTest installs the managed system dialer for the
// duration of a test and restores xray's default dialer when the cleanup runs.
func EnableManagedSocketsForTest() func() {
	managedDialerMu.Lock()
	if !managedDialerPerm && managedDialerTestRef == 0 {
		internet.UseAlternativeSystemDialer(&managedSystemDialer{})
		managedSocketsEnabled.Store(true)
	}
	managedDialerTestRef++
	managedDialerMu.Unlock()
	return sync.OnceFunc(func() {
		managedDialerMu.Lock()
		managedDialerTestRef--
		if !managedDialerPerm && managedDialerTestRef == 0 {
			managedSocketsEnabled.Store(false)
			internet.UseAlternativeSystemDialer(nil)
		}
		managedDialerMu.Unlock()
	})
}

type managedSystemDialer struct{ internet.DefaultSystemDialer }

func (d *managedSystemDialer) Dial(ctx context.Context, src xrayNet.Address, dst xrayNet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	if opts == nil || !strings.HasPrefix(opts.Interface, managedSocketPrefix) {
		return d.DefaultSystemDialer.Dial(ctx, src, dst, opts)
	}
	socket, ok := managedSockets.Load(opts.Interface)
	if !ok {
		return nil, owntraffic.Stale
	}
	if dst.Network != xrayNet.Network_TCP && dst.Network != xrayNet.Network_UDP {
		return nil, owntraffic.Unsupported
	}
	conn, err := socket.(*managedSocket).connect(ctx, dst.Network.SystemString(), dst.NetAddr())
	if tracker := flowTrackerFor(ctx); tracker != nil {
		tracker.recordSocketAttempt(err)
	}
	if err == nil && dst.Network == xrayNet.Network_UDP {
		pkt := newManagedPacketConn(conn, dst.NetAddr())
		return &xrayNet.PacketConnWrapper{PacketConn: pkt, Dest: pkt.remote}, nil
	}
	return conn, err
}

type socketPolicy struct {
	closeWithCaller    bool
	replaceOnRetry     bool
	requireHTTPGotConn bool
	sharedTransport    bool
}

type attemptKey struct {
	flow    any
	network string
}

// The marker survives transport-owned redials that discard the caller's context.
func registerManagedSocket(dial owntraffic.Dial, policy socketPolicy) (string, func()) {
	key := managedSocketPrefix + strconv.FormatUint(managedSocketID.Add(1), 10)
	ctx, cancel := context.WithCancel(context.Background())
	socket := &managedSocket{
		dial:               dial,
		closeWithCaller:    policy.closeWithCaller,
		replaceOnRetry:     policy.replaceOnRetry,
		requireHTTPGotConn: policy.requireHTTPGotConn,
		sharedTransport:    policy.sharedTransport,
		ctx:                ctx,
		cancel:             cancel,
		conns:              make(map[*socketConn]struct{}),
		inflight:           make(map[attemptKey]*socketConn),
	}
	managedSockets.Store(key, socket)
	return key, func() {
		managedSockets.Delete(key)
		socket.close()
	}
}

type managedSocket struct {
	dial               owntraffic.Dial
	closeWithCaller    bool
	replaceOnRetry     bool
	requireHTTPGotConn bool
	sharedTransport    bool
	ctx                context.Context
	cancel             context.CancelFunc
	mu                 sync.Mutex
	conns              map[*socketConn]struct{}
	inflight           map[attemptKey]*socketConn
}

func flowTrackerFor(ctx context.Context) *managedError {
	if tracker, _ := ctx.Value(managedErrorKey{}).(*managedError); tracker != nil {
		return tracker
	}
	if id := xrayCtx.IDFromContext(ctx); id != 0 {
		if v, ok := flowTrackers.Load(id); ok {
			return v.(*managedError)
		}
	}
	return nil
}

func flowAttemptKey(ctx context.Context, tracker *managedError, network string) (attemptKey, bool) {
	if tracker != nil {
		return attemptKey{flow: tracker, network: network}, true
	}
	if outbounds := xraySession.OutboundsFromContext(ctx); len(outbounds) > 0 {
		return attemptKey{flow: outbounds[len(outbounds)-1], network: network}, true
	}
	return attemptKey{}, false
}

func (s *managedSocket) connect(caller context.Context, network, addr string) (*socketConn, error) {
	if s.ctx.Err() != nil {
		return nil, owntraffic.Stale
	}
	tracker := flowTrackerFor(caller)
	akey, hasAttemptKey := flowAttemptKey(caller, tracker, network)
	if s.replaceOnRetry && hasAttemptKey {
		s.mu.Lock()
		prev := s.inflight[akey]
		delete(s.inflight, akey)
		s.mu.Unlock()
		if prev != nil {
			_ = prev.Close()
		}
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(caller))
	stop := context.AfterFunc(s.ctx, cancel)
	stopCaller := context.AfterFunc(caller, cancel)
	raw, err := s.dial(ctx, network, addr)
	stop()
	stopCaller()
	s.mu.Lock()
	if err != nil || raw == nil || s.ctx.Err() != nil || caller.Err() != nil {
		s.mu.Unlock()
		cancel()
		if raw != nil {
			raw.Close()
		}
		if s.ctx.Err() != nil {
			return nil, owntraffic.Stale
		}
		if caller.Err() != nil {
			return nil, owntraffic.Reason(context.Cause(caller))
		}
		return nil, owntraffic.Reason(err)
	}
	conn := &socketConn{Conn: raw}
	stopClose := func() bool { return false }
	conn.release = sync.OnceFunc(func() {
		cancel()
		s.mu.Lock()
		delete(s.conns, conn)
		if s.replaceOnRetry && hasAttemptKey && s.inflight[akey] == conn {
			delete(s.inflight, akey)
		}
		stop := stopClose
		s.mu.Unlock()
		stop()
		if tracker != nil {
			tracker.removeSocket(conn)
		}
	})
	var replaced *socketConn
	s.conns[conn] = struct{}{}
	if s.replaceOnRetry && hasAttemptKey {
		replaced = s.inflight[akey]
		s.inflight[akey] = conn
	}
	if s.closeWithCaller {
		// xray's per-flow transport dialers do not close sockets on handshake failure.
		stopClose = context.AfterFunc(caller, func() { conn.Close() })
	}
	s.mu.Unlock()
	if replaced != nil {
		_ = replaced.Close()
	}
	if tracker != nil && !s.sharedTransport {
		tracker.addSocket(conn, s.requireHTTPGotConn)
	}
	return conn, nil
}

func (s *managedSocket) close() {
	s.cancel()
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.inflight = nil
	s.mu.Unlock()
	for conn := range conns {
		conn.Close()
	}
}

type socketConn struct {
	net.Conn
	release func()
}

func (c *socketConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// Implement xray's finalmask.TcpMaskConn so XTLS Vision unwraps to the raw *net.TCPConn for splice.
func (*socketConn) TcpMaskConn()        {}
func (c *socketConn) RawConn() net.Conn { return c.Conn }
func (*socketConn) Splice() bool        { return true }

type managedPacketConn struct {
	*socketConn
	local  *net.UDPAddr
	remote *net.UDPAddr
}

func newManagedPacketConn(conn *socketConn, fallback string) *managedPacketConn {
	return &managedPacketConn{
		socketConn: conn,
		local:      udpAddrOf(conn.LocalAddr(), ""),
		remote:     udpAddrOf(conn.RemoteAddr(), fallback),
	}
}

func udpAddrOf(addr net.Addr, fallback string) *net.UDPAddr {
	if u, ok := addr.(*net.UDPAddr); ok && u != nil {
		return u
	}
	if ap, err := netip.ParseAddrPort(fallback); err == nil {
		return net.UDPAddrFromAddrPort(ap)
	}
	return &net.UDPAddr{IP: net.IPv4zero}
}

func (c *managedPacketConn) LocalAddr() net.Addr { return c.local }

func (c *managedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.socketConn.Read(p)
	return n, c.remote, err
}

func (c *managedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.socketConn.Write(p)
}

func BindManagedSockets(res *xrayconfig.BuildResult, bind func(xrayconfig.ServerDialTarget) owntraffic.Dial) (func(), map[string]error, error) {
	if !managedSocketsEnabled.Load() {
		return nil, nil, owntraffic.Unsupported
	}
	var releases []func()
	release := sync.OnceFunc(func() {
		for _, drop := range releases {
			drop()
		}
	})
	var failures map[string]error
	disable := func(ob *xrayConf.OutboundDetourConfig, err error) {
		reason := owntraffic.Reason(err)
		if failures == nil {
			failures = make(map[string]error)
		}
		failures[ob.Tag] = reason
		failMarker, failDrop := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
			return nil, reason
		}, socketPolicy{})
		releases = append(releases, failDrop)
		xrayconfig.DisableManagedOutbound(ob, failMarker)
	}
	for i := range res.Config.OutboundConfigs {
		ob := &res.Config.OutboundConfigs[i]
		target, ok := res.ServerDials[ob.Tag]
		if !ok {
			continue
		}
		dlHost, hasDownload, dlErr := xrayconfig.XHTTPDownloadHost(ob)
		if dlErr != nil {
			disable(ob, dlErr)
			continue
		}
		dial := bind(target)
		if ob.Protocol == "http" {
			alias := strings.ToLower(rand.Text()) + ".invalid"
			if err := xrayconfig.IsolateManagedHTTPProxy(ob, target.Host, alias); err != nil {
				disable(ob, err)
				continue
			}
			checkedDial := dial
			dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil || host != alias {
					return nil, owntraffic.AddressRejected
				}
				return checkedDial(ctx, network, net.JoinHostPort(target.Host, port))
			}
		} else if ob.Protocol == "socks" {
			baseDial := dial
			dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if network == "udp" {
					if host, _, err := net.SplitHostPort(addr); err == nil {
						if _, perr := netip.ParseAddr(host); perr == nil {
							relayTarget := target
							relayTarget.Host = host
							relayTarget.Link = ""
							return bind(relayTarget)(ctx, network, addr)
						}
					}
				}
				return baseDial(ctx, network, addr)
			}
		}
		policy := socketPolicyFor(ob)
		marker, drop := registerManagedSocket(dial, policy)
		var dlMarker string
		var dlDrop func()
		if hasDownload {
			dlTarget := target
			if dlHost != "" {
				dlTarget.Host = dlHost
				if !owntraffic.SameHost(dlHost, target.Host) {
					dlTarget.Link = ""
				}
			}
			dlMarker, dlDrop = registerManagedSocket(bind(dlTarget), socketPolicy{requireHTTPGotConn: true})
		}
		if err := xrayconfig.MarkManagedServerDial(ob, marker, dlMarker); err != nil {
			drop()
			if dlDrop != nil {
				dlDrop()
			}
			disable(ob, err)
			continue
		}
		releases = append(releases, drop)
		if dlDrop != nil {
			releases = append(releases, dlDrop)
		}
	}
	return release, failures, nil
}

func socketPolicyFor(ob *xrayConf.OutboundDetourConfig) socketPolicy {
	if ob.StreamSetting == nil || ob.StreamSetting.Network == nil {
		return socketPolicy{closeWithCaller: true, replaceOnRetry: true}
	}
	switch string(*ob.StreamSetting.Network) {
	case "tcp", "raw", "httpupgrade", "websocket":
		return socketPolicy{closeWithCaller: true, replaceOnRetry: true}
	case "grpc":
		return socketPolicy{sharedTransport: true}
	case "xhttp":
		return socketPolicy{requireHTTPGotConn: true}
	default:
		return socketPolicy{}
	}
}

type attemptConn struct {
	net.Conn
	release func()
}

func (c *attemptConn) Close() error {
	c.release()
	return c.Conn.Close()
}

func (*attemptConn) TcpMaskConn()        {}
func (c *attemptConn) RawConn() net.Conn { return c.Conn }
func (*attemptConn) Splice() bool        { return true }

func DialChecked(ctx context.Context, endpoint owntraffic.Endpoint, network, addr string, dial owntraffic.Dial) (net.Conn, error) {
	if network != "tcp" && network != "udp" {
		return nil, owntraffic.Unsupported
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil || !owntraffic.SameHost(host, endpoint.Name) {
		return nil, owntraffic.AddressRejected
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || len(endpoint.Addresses) == 0 {
		return nil, owntraffic.AddressRejected
	}
	overallDeadline, hasDeadline := ctx.Deadline()
	if !hasDeadline && len(endpoint.Addresses) > 1 {
		overallDeadline = time.Now().Add(defaultDialCheckedBudget)
	}
	for i, ip := range endpoint.Addresses {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		attempt := ctx
		cancelAttempt := func(error) {}
		stopTimer := func() bool { return true }
		if remaining := len(endpoint.Addresses) - i; remaining > 1 {
			budget := time.Until(overallDeadline)
			if budget <= 0 {
				return nil, owntraffic.Unavailable
			}
			perAddr := budget / time.Duration(remaining)
			if perAddr <= 0 {
				perAddr = time.Millisecond
			}
			attempt, cancelAttempt = context.WithCancelCause(ctx)
			timer := time.AfterFunc(perAddr, func() { cancelAttempt(owntraffic.Unavailable) })
			stopTimer = timer.Stop
		}
		conn, err := dial(attempt, network, netip.AddrPortFrom(ip, uint16(port)).String())
		timedOut := !stopTimer()
		if err == nil && conn != nil && !timedOut {
			if attempt != ctx {
				return &attemptConn{Conn: conn, release: sync.OnceFunc(func() { cancelAttempt(nil) })}, nil
			}
			return conn, nil
		}
		if conn != nil {
			conn.Close()
		}
		cancelAttempt(nil)
		if timedOut || (ctx.Err() == nil && errors.Is(context.Cause(attempt), owntraffic.Unavailable)) {
			err = owntraffic.Unavailable
		}
		var op *net.OpError
		reason := owntraffic.Reason(err)
		if reason != owntraffic.Unavailable && !(reason == owntraffic.Destination && errors.As(err, &op) && op.Op == "dial") {
			return nil, reason
		}
	}
	return nil, owntraffic.Unavailable
}

func Dial(ctx context.Context, inst *xrayCore.Instance, outboundTag, network, addr string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, owntraffic.AddressRejected
	}
	port, err := xrayNet.PortFromString(portText)
	if err != nil || port == 0 {
		return nil, owntraffic.AddressRejected
	}
	var dest xrayNet.Destination
	switch network {
	case "tcp":
		dest = xrayNet.TCPDestination(xrayNet.ParseAddress(host), port)
	case "udp":
		dest = xrayNet.UDPDestination(xrayNet.ParseAddress(host), port)
	default:
		return nil, owntraffic.Unsupported
	}
	if outboundTag != "" {
		ctx = xraySession.ContextWithOutbounds(ctx, nil)
		ctx = xraySession.ContextWithContent(ctx, &xraySession.Content{SkipDNSResolve: true})
		ctx = xraySession.SetForcedOutboundTagToContext(ctx, outboundTag)
	}
	return xrayCore.Dial(ctx, inst, dest)
}

func DialTCP(ctx context.Context, inst *xrayCore.Instance, outboundTag, addr string) (net.Conn, error) {
	return Dial(ctx, inst, outboundTag, "tcp", addr)
}

type managedError struct {
	mu       sync.Mutex
	socket   error
	terminal error
	failed   bool
	sockets  map[*socketConn]bool
	flowID   xrayCtx.ID
	flowCtx  context.Context
	retried  atomic.Bool
}

type (
	managedErrorKey         struct{}
	outboundDialObserverKey struct{}
)

// FlowValue looks up key on ctx, falling back to the tracked flow's context
// when a transport dial (such as gRPC) preserves only the flow ID.
func FlowValue(ctx context.Context, key any) any {
	if v := ctx.Value(key); v != nil {
		return v
	}
	if tracker := flowTrackerFor(ctx); tracker != nil && tracker.flowCtx != nil {
		return tracker.flowCtx.Value(key)
	}
	return nil
}

// WithOutboundDialObserver attaches a callback invoked when a tracked dial
// targets an outbound tag on an xray instance.
func WithOutboundDialObserver(ctx context.Context, fn func(*xrayCore.Instance, string)) context.Context {
	return context.WithValue(ctx, outboundDialObserverKey{}, fn)
}

func NotifyOutboundDial(ctx context.Context, inst *xrayCore.Instance, tag string) {
	if fn, _ := FlowValue(ctx, outboundDialObserverKey{}).(func(*xrayCore.Instance, string)); fn != nil && inst != nil && tag != "" {
		fn(inst, tag)
	}
}

func TrackFlow(ctx context.Context) (context.Context, func()) {
	if !managedSocketsEnabled.Load() {
		return ctx, func() {}
	}
	if _, ok := ctx.Value(managedErrorKey{}).(*managedError); ok {
		return ctx, func() {}
	}
	ctx, tracker := attachManagedError(ctx)
	return ctx, tracker.finish
}

func attachManagedError(ctx context.Context) (context.Context, *managedError) {
	tracker := &managedError{flowCtx: ctx}
	id := xrayCtx.IDFromContext(ctx)
	if id != 0 {
		if _, loaded := flowTrackers.LoadOrStore(id, tracker); loaded {
			id = 0
		}
	}
	for id == 0 {
		cand := xraySession.NewID()
		if cand == 0 {
			continue
		}
		if _, loaded := flowTrackers.LoadOrStore(cand, tracker); !loaded {
			id = cand
			ctx = xrayCtx.ContextWithID(ctx, id)
		}
	}
	tracker.flowID = id
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn:              func(info httptrace.GotConnInfo) { tracker.releaseHTTPConn(info) },
		GotFirstResponseByte: func() { tracker.releasePendingHTTPConns() },
	})
	ctx = context.WithValue(ctx, managedErrorKey{}, tracker)
	ctx = xraySession.TrackedConnectionError(ctx, tracker)
	return ctx, tracker
}

func unwrapSocketConn(c net.Conn) *socketConn {
	for range 16 {
		if c == nil {
			return nil
		}
		if sc, ok := c.(*socketConn); ok {
			return sc
		}
		switch w := c.(type) {
		case interface{ NetConn() net.Conn }:
			c = w.NetConn()
		case interface{ RawConn() net.Conn }:
			c = w.RawConn()
		case *stat.CounterConnection:
			c = w.Connection
		case interface{ UnderlyingConn() net.Conn }:
			c = w.UnderlyingConn()
		default:
			return nil
		}
	}
	return nil
}

func (e *managedError) releaseHTTPConn(info httptrace.GotConnInfo) {
	if info.Reused {
		return
	}
	sc := unwrapSocketConn(info.Conn)
	e.mu.Lock()
	if sc != nil {
		delete(e.sockets, sc)
	} else {
		for conn, needsGotConn := range e.sockets {
			if needsGotConn {
				delete(e.sockets, conn)
			}
		}
	}
	e.mu.Unlock()
}

func (e *managedError) releasePendingHTTPConns() {
	e.mu.Lock()
	for conn, needsGotConn := range e.sockets {
		if needsGotConn {
			delete(e.sockets, conn)
		}
	}
	e.mu.Unlock()
}

func (e *managedError) finish() {
	if e.flowID != 0 {
		flowTrackers.CompareAndDelete(e.flowID, e)
	}
	e.mu.Lock()
	var toClose []*socketConn
	for conn, needsGotConn := range e.sockets {
		if needsGotConn {
			toClose = append(toClose, conn)
		}
	}
	e.sockets = nil
	e.mu.Unlock()
	for _, conn := range toClose {
		_ = conn.Close()
	}
}

func (e *managedError) addSocket(conn *socketConn, requireHTTPGotConn bool) {
	e.mu.Lock()
	failed := e.failed
	if !failed {
		if e.sockets == nil {
			e.sockets = make(map[*socketConn]bool)
		}
		e.sockets[conn] = requireHTTPGotConn
	}
	e.mu.Unlock()
	if failed {
		_ = conn.Close()
	}
}

func (e *managedError) removeSocket(conn *socketConn) {
	e.mu.Lock()
	delete(e.sockets, conn)
	e.mu.Unlock()
}

func (e *managedError) closeSockets() {
	e.mu.Lock()
	e.failed = true
	sockets := e.sockets
	e.sockets = nil
	e.mu.Unlock()
	for conn := range sockets {
		_ = conn.Close()
	}
}

func AllowEndpointRetry(ctx context.Context) bool {
	tracker := flowTrackerFor(ctx)
	return tracker != nil && tracker.retried.CompareAndSwap(false, true)
}

func (e *managedError) recordSocketAttempt(err error) {
	e.mu.Lock()
	e.socket = err
	e.mu.Unlock()
}

func (e *managedError) SubmitError(err error) {
	e.mu.Lock()
	// Xray's retry error renders, but does not unwrap, the individual attempts.
	text := err.Error()
	switch {
	case strings.Contains(text, "pinnedPeerCertSha256"), strings.Contains(text, "peer cert is invalid"),
		strings.Contains(text, "x509:"), strings.Contains(text, "REALITY: processed invalid connection"):
		e.terminal = owntraffic.Identity
	default:
		reason := owntraffic.Reason(err)
		if reason == owntraffic.Destination && e.socket != nil {
			reason = owntraffic.Reason(e.socket)
		}
		if e.terminal != owntraffic.Identity {
			e.terminal = reason
		}
	}
	e.failed = true
	sockets := e.sockets
	e.sockets = nil
	e.mu.Unlock()
	for conn := range sockets {
		_ = conn.Close()
	}
}

type managedConn struct {
	net.Conn
	tracker *managedError
}

func (c managedConn) Close() error {
	c.tracker.finish()
	return c.Conn.Close()
}

func (c managedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, c.checked(err)
}

func (c managedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, c.checked(err)
}

func (c managedConn) checked(err error) error {
	if err != nil {
		c.tracker.mu.Lock()
		defer c.tracker.mu.Unlock()
		if c.tracker.terminal != nil {
			return c.tracker.terminal
		}
	}
	return err
}

func DialManaged(ctx context.Context, inst *xrayCore.Instance, outboundTag, network, addr string) (net.Conn, error) {
	ctx, tracker := attachManagedError(ctx)
	if outboundTag != "" {
		NotifyOutboundDial(ctx, inst, outboundTag)
	}
	conn, err := Dial(ctx, inst, outboundTag, network, addr)
	if err != nil {
		tracker.closeSockets()
		tracker.finish()
		return nil, err
	}
	return managedConn{Conn: conn, tracker: tracker}, nil
}

func DialManagedTCP(ctx context.Context, inst *xrayCore.Instance, outboundTag, addr string) (net.Conn, error) {
	return DialManaged(ctx, inst, outboundTag, "tcp", addr)
}
