//go:build !no_xray

package xraydialer

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayCtx "github.com/xtls/xray-core/common/ctx"
	xrayNet "github.com/xtls/xray-core/common/net"
	xraySession "github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
)

const managedSocketPrefix = "glitch-own-traffic:"

var (
	managedSocketID       atomic.Uint64
	managedSockets        sync.Map
	managedSocketsEnabled atomic.Bool
	flowTrackers          sync.Map
)

var installManagedDialer = sync.OnceFunc(func() {
	internet.UseAlternativeSystemDialer(&managedSystemDialer{})
})

// EnableManagedSockets must run before xray starts dialing.
func EnableManagedSockets() {
	installManagedDialer()
	managedSocketsEnabled.Store(true)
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
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// The marker survives transport-owned redials that discard the caller's context.
func registerManagedSocket(dial owntraffic.Dial, quic bool) (string, func()) {
	key := managedSocketPrefix + strconv.FormatUint(managedSocketID.Add(1), 10)
	ctx, cancel := context.WithCancel(context.Background())
	socket := &managedSocket{
		dial:   dial,
		quic:   quic,
		ctx:    ctx,
		cancel: cancel,
		conns:  make(map[weak.Pointer[socketConn]]struct{}),
	}
	managedSockets.Store(key, socket)
	return key, func() {
		managedSockets.Delete(key)
		socket.close()
	}
}

type managedSocket struct {
	dial   owntraffic.Dial
	quic   bool
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	conns  map[weak.Pointer[socketConn]]struct{}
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

func (s *managedSocket) connect(caller context.Context, network, addr string) (*socketConn, error) {
	if s.ctx.Err() != nil {
		return nil, owntraffic.Stale
	}
	setupDeadline := time.Now().Add(owntraffic.SetupBudget)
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
	ref := weak.Make(conn)
	var setup *time.Timer
	// The cleanup and timer must be able to close the carrier without retaining conn.
	conn.close = sync.OnceValue(func() error {
		s.mu.Lock()
		if setup != nil {
			setup.Stop()
		}
		s.mu.Unlock()
		cancel()
		err := raw.Close()
		s.mu.Lock()
		delete(s.conns, ref)
		s.mu.Unlock()
		return err
	})
	runtime.AddCleanup(conn, func(closeSocket func() error) { _ = closeSocket() }, conn.close)
	// QUIC setup requires a reply. An ordinary UDP relay can send indefinitely without one.
	if network == "tcp" || s.quic {
		closeSocket := conn.close
		setup = time.AfterFunc(time.Until(setupDeadline), func() { _ = closeSocket() })
		conn.setup = setup
	}
	s.conns[ref] = struct{}{}
	s.mu.Unlock()
	return conn, nil
}

func (s *managedSocket) close() {
	s.cancel()
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()
	for ref := range conns {
		if conn := ref.Value(); conn != nil {
			conn.Close()
		}
	}
}

type socketConn struct {
	net.Conn
	close func() error
	setup *time.Timer
}

func (c *socketConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	// A TCP FIN also establishes that the peer responded.
	if c.setup != nil && (n > 0 || errors.Is(err, io.EOF)) {
		c.setup.Stop()
	}
	c.closeOnError(err)
	return n, err
}

func (c *socketConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.closeOnError(err)
	return n, err
}

func (c *socketConn) closeOnError(err error) {
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded) {
		_ = c.Close()
	}
}

func (c *socketConn) Close() error {
	err := c.close()
	runtime.KeepAlive(c)
	return err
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
		}, false)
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
		stream := ob.StreamSetting
		xhttp := stream != nil && stream.Network != nil && string(*stream.Network) == "xhttp"
		marker, drop := registerManagedSocket(dial, xhttp)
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
			dlMarker, dlDrop = registerManagedSocket(bind(dlTarget), true)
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
	if !hasDeadline {
		overallDeadline = time.Now().Add(owntraffic.SetupBudget)
	}
	for i, ip := range endpoint.Addresses {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		remaining := len(endpoint.Addresses) - i
		budget := time.Until(overallDeadline)
		if budget <= 0 {
			return nil, owntraffic.Unavailable
		}
		perAddr := budget / time.Duration(remaining)
		if perAddr <= 0 {
			perAddr = time.Millisecond
		}
		attempt, cancelAttempt := context.WithCancelCause(ctx)
		timer := time.AfterFunc(perAddr, func() { cancelAttempt(owntraffic.Unavailable) })
		type dialResult struct {
			conn net.Conn
			err  error
		}
		done := make(chan dialResult, 1)
		go func() {
			c, derr := dial(attempt, network, netip.AddrPortFrom(ip, uint16(port)).String())
			done <- dialResult{conn: c, err: derr}
		}()
		var conn net.Conn
		var derr error
		var timedOut bool
		select {
		case res := <-done:
			timedOut = !timer.Stop()
			conn, derr = res.conn, res.err
		case <-attempt.Done():
			timedOut = !timer.Stop()
			derr = context.Cause(attempt)
			go func() {
				if late := <-done; late.conn != nil {
					late.conn.Close()
				}
			}()
		}
		if derr == nil && conn != nil && !timedOut {
			return &attemptConn{Conn: conn, release: sync.OnceFunc(func() { cancelAttempt(nil) })}, nil
		}
		if conn != nil {
			conn.Close()
		}
		cancelAttempt(nil)
		if timedOut || (ctx.Err() == nil && errors.Is(context.Cause(attempt), owntraffic.Unavailable)) {
			derr = owntraffic.Unavailable
		}
		var op *net.OpError
		reason := owntraffic.Reason(derr)
		if reason != owntraffic.Unavailable && !(reason == owntraffic.Destination && errors.As(derr, &op) && op.Op == "dial") {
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
	mu             sync.Mutex
	socket         error
	terminal       error
	flowID         xrayCtx.ID
	dialObserver   func(*xrayCore.Instance, string)
	recursionGuard any
	retried        atomic.Bool
}

type (
	managedErrorKey         struct{}
	outboundDialObserverKey struct{}
	recursionGuardKey       struct{}
)

// WithRecursionGuard attaches a recursion-guard value that survives transport
// dials preserving only the flow ID.
func WithRecursionGuard(ctx context.Context, guard any) context.Context {
	return context.WithValue(ctx, recursionGuardKey{}, guard)
}

// RecursionGuard returns the recursion-guard value attached to ctx or its
// tracked flow.
func RecursionGuard(ctx context.Context) any {
	if v := ctx.Value(recursionGuardKey{}); v != nil {
		return v
	}
	if tracker := flowTrackerFor(ctx); tracker != nil {
		return tracker.recursionGuard
	}
	return nil
}

// WithOutboundDialObserver attaches a callback invoked when a tracked dial
// targets an outbound tag on an xray instance.
func WithOutboundDialObserver(ctx context.Context, fn func(*xrayCore.Instance, string)) context.Context {
	return context.WithValue(ctx, outboundDialObserverKey{}, fn)
}

func outboundDialObserverFor(ctx context.Context) func(*xrayCore.Instance, string) {
	if fn, _ := ctx.Value(outboundDialObserverKey{}).(func(*xrayCore.Instance, string)); fn != nil {
		return fn
	}
	if tracker := flowTrackerFor(ctx); tracker != nil {
		return tracker.dialObserver
	}
	return nil
}

func NotifyOutboundDial(ctx context.Context, inst *xrayCore.Instance, tag string) {
	if !managedSocketsEnabled.Load() || inst == nil || tag == "" {
		return
	}
	if fn := outboundDialObserverFor(ctx); fn != nil {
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
	observer, _ := ctx.Value(outboundDialObserverKey{}).(func(*xrayCore.Instance, string))
	tracker := &managedError{
		dialObserver:   observer,
		recursionGuard: ctx.Value(recursionGuardKey{}),
	}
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
	ctx = context.WithValue(ctx, managedErrorKey{}, tracker)
	ctx = xraySession.TrackedConnectionError(ctx, tracker)
	return ctx, tracker
}

func (e *managedError) finish() {
	flowTrackers.CompareAndDelete(e.flowID, e)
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
	defer e.mu.Unlock()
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
		tracker.finish()
		return nil, err
	}
	return managedConn{Conn: conn, tracker: tracker}, nil
}

func DialManagedTCP(ctx context.Context, inst *xrayCore.Instance, outboundTag, addr string) (net.Conn, error) {
	return DialManaged(ctx, inst, outboundTag, "tcp", addr)
}
