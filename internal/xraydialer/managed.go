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
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/internal/activation"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/internal/managedstate"
	"github.com/xtls/xray-core/app/proxyman"
	xrayCtx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/dice"
	xrayNet "github.com/xtls/xray-core/common/net"
	xraySession "github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
)

const managedSocketPrefix = "glitch-own-traffic:"

type socketCleanup func(*socketConn, func() error) func()

var addSocketCleanupHook atomic.Pointer[socketCleanup]

func addSocketCleanup(conn *socketConn, closeSocket func() error) func() {
	return runtime.AddCleanup(conn, func(closeSocket func() error) { _ = closeSocket() }, closeSocket).Stop
}

var (
	managedSocketID atomic.Uint64
	managedSockets  sync.Map
	flowTrackers    sync.Map
)

var installManagedDialer = sync.OnceFunc(func() {
	internet.UseAlternativeSystemDialer(&managedSystemDialer{})
})

// InstallManagedDialer must run before xray starts dialing.
func InstallManagedDialer() {
	installManagedDialer()
}

func EnableManagedSockets() {
	InstallManagedDialer()
	activation.Enabled.Store(true)
}

type managedSystemDialer struct{ internet.DefaultSystemDialer }

func (d *managedSystemDialer) Dial(ctx context.Context, src xrayNet.Address, dst xrayNet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	if conn, err, handled := xrayconfig.DialRecordQuery(ctx, opts.GetInterface()); handled {
		return conn, err
	}
	if strings.HasPrefix(opts.GetInterface(), instanceSocketPrefix) {
		return d.dialInstance(ctx, src, dst, opts)
	}
	if opts == nil || !strings.HasPrefix(opts.Interface, managedSocketPrefix) {
		if runtime.GOOS == "windows" {
			src = windowsDirectSource(src, dst, opts.GetInterface())
		}
		return d.DefaultSystemDialer.Dial(ctx, src, dst, opts)
	}
	socket, ok := managedSockets.Load(opts.Interface)
	if !ok {
		sweep.refused(opts.Interface)
		return nil, owntraffic.Stale
	}
	if dst.Network != xrayNet.Network_TCP && dst.Network != xrayNet.Network_UDP {
		return nil, owntraffic.Unsupported
	}
	managed := socket.(*managedSocket)
	marked := instanceSocketDial{}
	if dial := managed.marked.Load(); dial != nil {
		marked = *dial
	}
	dst = marked.reveal(dst)
	conn, err := managed.connect(ctx, dst.Network.SystemString(), dst.NetAddr())
	if tracker := flowTrackerFor(ctx); tracker != nil {
		tracker.recordSocketAttempt(err)
	}
	if err != nil {
		return nil, err
	}
	if marked.inTheClear {
		if err := requirePrivatePeer(conn.RemoteAddr()); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	if dst.Network == xrayNet.Network_UDP {
		pkt := newManagedPacketConn(conn, dst.NetAddr())
		return &xrayNet.PacketConnWrapper{PacketConn: marked.packets(pkt, pkt.remote), Dest: pkt.remote}, nil
	}
	return conn, nil
}

func windowsDirectSource(src xrayNet.Address, dst xrayNet.Destination, interfaceName string) xrayNet.Address {
	// Keep the interface pin when the IPv4 source cannot bind an IPv6 socket.
	if interfaceName != "" && src != nil && src.Family().IsIPv4() && dst.Address != nil && dst.Address.Family().IsIPv6() {
		return nil
	}
	return src
}

// The marker survives transport-owned redials that discard the caller's context.
func registerManagedSocket(dial owntraffic.Dial, policy socketPolicy) (string, func()) {
	key := managedSocketPrefix + strconv.FormatUint(managedSocketID.Add(1), 10)
	ctx, cancel := context.WithCancel(context.Background())
	socket := &managedSocket{
		dial:   dial,
		policy: policy,
		ctx:    ctx,
		cancel: cancel,
		conns:  make(map[weak.Pointer[socketConn]]func() error),
	}
	socket.dials, socket.cancelDials = context.WithCancel(ctx)
	managedSockets.Store(key, socket)
	return key, func() {
		managedSockets.Delete(key)
		socket.close()
	}
}

type managedSocket struct {
	marked      atomic.Pointer[instanceSocketDial]
	dial        owntraffic.Dial
	policy      socketPolicy
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	dials       context.Context
	cancelDials context.CancelFunc
	conns       map[weak.Pointer[socketConn]]func() error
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

// Dial callbacks can read xray's full context during the dial. A lazy chain hop
// can outlive the callback and only needs the flow ID and recursion data.
type managedDialContext struct {
	context.Context
	caller atomic.Pointer[context.Context]
}

func (c *managedDialContext) Value(key any) any {
	if value := c.Context.Value(key); value != nil {
		return value
	}
	if caller := c.caller.Load(); caller != nil {
		return (*caller).Value(key)
	}
	return nil
}

func (s *managedSocket) connect(caller context.Context, network, addr string) (*socketConn, error) {
	if s.ctx.Err() != nil {
		return nil, owntraffic.Stale
	}
	s.mu.Lock()
	dials := s.dials
	s.mu.Unlock()
	var setupDeadline time.Time
	if network == "tcp" && s.policy.tcpSetup || network == "udp" && s.policy.quicIdle > 0 {
		setupDeadline = time.Now().Add(managedstate.SocketSetupBudget)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if id := xrayCtx.IDFromContext(caller); id != 0 {
		ctx = xrayCtx.ContextWithID(ctx, id)
	}
	if guard := RecursionGuard(caller); guard != nil {
		ctx = WithRecursionGuard(ctx, guard)
	}
	if observe := outboundDialObserverFor(caller); observe != nil {
		ctx = WithOutboundDialObserver(ctx, observe)
	}
	dialCtx := &managedDialContext{Context: ctx}
	dialCtx.caller.Store(&caller)
	stop := context.AfterFunc(dials, cancel)
	stopCaller := context.AfterFunc(caller, cancel)
	raw, err := s.dial(dialCtx, network, addr)
	dialCtx.caller.Store(nil)
	stop()
	stopCaller()

	s.mu.Lock()
	if err != nil || raw == nil || dials.Err() != nil || caller.Err() != nil {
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
		if dials.Err() != nil {
			return nil, owntraffic.Unavailable
		}
		return nil, owntraffic.Reason(err)
	}

	conn := &socketConn{Conn: raw}
	ref := weak.Make(conn)
	var cleanupStop func()
	var stopWatch func()
	conn.close = sync.OnceValue(func() error {
		s.mu.Lock()
		stop := stopWatch
		stopCleanup := cleanupStop
		s.mu.Unlock()
		if stop != nil {
			stop()
		}
		if wrapper := ref.Value(); wrapper != nil {
			stopCleanup()
			runtime.KeepAlive(wrapper)
		}
		cancel()
		err := raw.Close()
		s.mu.Lock()
		delete(s.conns, ref)
		s.mu.Unlock()
		return err
	})
	register := addSocketCleanup
	if hook := addSocketCleanupHook.Load(); hook != nil {
		register = *hook
	}
	cleanupStop = register(conn, conn.close)
	if !setupDeadline.IsZero() {
		closeSocket := conn.close
		idle := time.Duration(0)
		if network == "udp" {
			idle = s.policy.quicIdle
		}
		conn.received, stopWatch = watchSocketReceive(setupDeadline, idle, func() { _ = closeSocket() })
	}
	s.conns[ref] = conn.close
	s.mu.Unlock()
	return conn, nil
}

func (s *managedSocket) close() {
	s.cancel()
	s.reset()
}

func (s *managedSocket) reset() {
	s.mu.Lock()
	s.cancelDials()
	conns := s.conns
	s.conns = nil
	if s.ctx.Err() == nil {
		s.conns = make(map[weak.Pointer[socketConn]]func() error)
		s.dials, s.cancelDials = context.WithCancel(s.ctx)
	}
	s.mu.Unlock()
	for _, closeSocket := range conns {
		_ = closeSocket()
	}
}

type socketConn struct {
	net.Conn
	close    func() error
	received func()
}

func (c *socketConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	// A FIN also establishes that the TCP peer responded.
	if c.received != nil && (n > 0 || errors.Is(err, io.EOF)) {
		c.received()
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
	socket *socketConn
	local  *net.UDPAddr
	remote *net.UDPAddr
}

func newManagedPacketConn(conn *socketConn, fallback string) *managedPacketConn {
	return &managedPacketConn{
		socket: conn,
		local:  udpAddrOf(conn.LocalAddr(), ""),
		remote: udpAddrOf(conn.RemoteAddr(), fallback),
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

func (c *managedPacketConn) LocalAddr() net.Addr               { return c.local }
func (c *managedPacketConn) Close() error                      { return c.socket.Close() }
func (c *managedPacketConn) SetDeadline(t time.Time) error     { return c.socket.SetDeadline(t) }
func (c *managedPacketConn) SetReadDeadline(t time.Time) error { return c.socket.SetReadDeadline(t) }
func (c *managedPacketConn) SetWriteDeadline(t time.Time) error {
	return c.socket.SetWriteDeadline(t)
}

func (c *managedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, err := c.socket.Conn.Read(p)
		if isDatagramPeerError(err) || errors.Is(err, datagramSizeError) {
			continue
		}
		if n > 0 && c.socket.received != nil {
			c.socket.received()
		}
		runtime.KeepAlive(c)
		return n, c.remote, err
	}
}

func (c *managedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	n, err := c.socket.Conn.Write(p)
	runtime.KeepAlive(c)
	if isDatagramPeerError(err) {
		return len(p), nil
	}
	return n, err
}

func isDatagramPeerError(err error) bool {
	for _, ignored := range datagramPeerErrors {
		if errors.Is(err, ignored) {
			return true
		}
	}
	return false
}

type socketPolicy struct {
	tcpSetup bool
	quicIdle time.Duration
}

func outboundSocketPolicy(ob *xrayConf.OutboundDetourConfig) socketPolicy {
	policy := socketPolicy{tcpSetup: ob.Protocol == "http" || ob.Protocol == "socks"}
	stream := ob.StreamSetting
	if stream == nil {
		return policy
	}
	policy.tcpSetup = policy.tcpSetup || stream.Security == "tls" || stream.Security == "reality"
	if stream.Network != nil {
		switch *stream.Network {
		case "websocket", "httpupgrade", "grpc":
			policy.tcpSetup = true
		case "xhttp", "hysteria":
			policy.quicIdle = xhttpQUICIdle(stream.FinalMask)
		}
	}
	return policy
}

func xhttpQUICIdle(mask *xrayConf.FinalMask) time.Duration {
	// The pinned quic-go Chrome profile overrides MaxIdleTimeout.
	if mask == nil || mask.QuicParams == nil || !mask.QuicParams.DisableChromeParrot {
		return managedstate.ChromeQUICIdleTimeout
	}
	if mask.QuicParams.MaxIdleTimeout > 0 {
		return time.Duration(mask.QuicParams.MaxIdleTimeout) * time.Second
	}
	return xrayNet.ConnIdleTimeout
}

// The QUIC timer checks the latest receive deadline when it fires, so a packet
// only updates a timestamp. TCP has no receive timeout after the first reply.
func watchSocketReceive(deadline time.Time, idle time.Duration, closeSocket func()) (received, stop func()) {
	if idle == 0 {
		timer := time.AfterFunc(time.Until(deadline), closeSocket)
		stop := sync.OnceFunc(func() { timer.Stop() })
		return stop, stop
	}
	// A send just before the idle deadline may give QUIC another idle interval.
	idle += idle
	var mu sync.Mutex
	var timer *time.Timer
	heard := false
	mu.Lock()
	timer = time.AfterFunc(time.Until(deadline), func() {
		mu.Lock()
		if deadline.IsZero() {
			mu.Unlock()
			return
		}
		if wait := time.Until(deadline); wait > 0 {
			timer.Reset(wait)
			mu.Unlock()
			return
		}
		deadline = time.Time{}
		mu.Unlock()
		closeSocket()
	})
	mu.Unlock()
	return func() {
			mu.Lock()
			if !deadline.IsZero() {
				deadline = time.Now().Add(idle)
				if !heard {
					heard = true
					timer.Reset(idle)
				}
			}
			mu.Unlock()
		}, func() {
			mu.Lock()
			deadline = time.Time{}
			timer.Stop()
			mu.Unlock()
		}
}

func BindManagedSockets(res *xrayconfig.BuildResult, bind func(xrayconfig.ServerDialTarget) owntraffic.Dial) (func(), map[string]error, error) {
	if !activation.Enabled.Load() {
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
		dlHost, dlSecure, dlMask, dlErr := xrayconfig.XHTTPDownloadDial(ob)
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
		marker, drop := registerManagedSocket(dial, outboundSocketPolicy(ob))
		var dlMarker string
		var dlDrop func()
		if dlHost != "" {
			dlTarget := target
			dlTarget.Host = dlHost
			if !owntraffic.SameHost(dlHost, target.Host) {
				dlTarget.Link = ""
			}
			dlPolicy := socketPolicy{tcpSetup: dlSecure, quicIdle: xhttpQUICIdle(dlMask)}
			dlMarker, dlDrop = registerManagedSocket(bind(dlTarget), dlPolicy)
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

// Dial opens a flow through the outbound, or the one the router picks for no tag.
// A name that the outbound has this side look up is asked of inst's own DNS
// client: xray would ask the session's.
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
	manager := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	handler := manager.GetDefaultHandler()
	if outboundTag != "" {
		handler = manager.GetHandler(outboundTag)
	}
	if outboundTag == "" && instance.HasTunnelNames(inst) {
		// The router may pick another server than the first: LookUpForTunnel looks
		// the name up for the one it picks. The router itself would ask the
		// session's resolvers.
		ctx = context.WithValue(ctx, nameLeftKey{}, true)
		ctx = xraySession.ContextWithContent(ctx, &xraySession.Content{SkipDNSResolve: true})
	} else if dest, err = lookUpTarget(ctx, inst, handler, dest); err != nil {
		return nil, err
	}
	if outboundTag != "" {
		ctx = xraySession.ContextWithOutbounds(ctx, nil)
		ctx = xraySession.ContextWithContent(ctx, dialContent(handler))
		ctx = xraySession.SetForcedOutboundTagToContext(ctx, outboundTag)
	}
	return xrayCore.Dial(ctx, inst, dest)
}

func lookUpTarget(ctx context.Context, inst *xrayCore.Instance, handler outbound.Handler, dest xrayNet.Destination) (xrayNet.Destination, error) {
	if handler == nil || handler.SenderSettings() == nil || !dest.Address.Family().IsDomain() {
		return dest, nil
	}
	settings, err := handler.SenderSettings().GetInstance()
	if err != nil {
		return dest, err
	}
	sender, ok := settings.(*proxyman.SenderConfig)
	if !ok || !sender.TargetStrategy.HasStrategy() {
		return dest, nil
	}
	strategy, client := sender.TargetStrategy, instance.TunnelNames(inst)
	type answer struct {
		ips []net.IP
		err error
	}
	answers := make(chan answer, 1)
	go func() {
		ips, _, err := client.LookupIP(dest.Address.Domain(), dns.IPOption{IPv4Enable: strategy.PreferIP4(), IPv6Enable: strategy.PreferIP6()})
		if (err != nil || len(ips) == 0) && strategy.HasFallback() {
			ips, _, err = client.LookupIP(dest.Address.Domain(), dns.IPOption{IPv4Enable: strategy.FallbackIP4(), IPv6Enable: strategy.FallbackIP6()})
		}
		if err == nil && len(ips) == 0 {
			err = dns.ErrEmptyResponse
		}
		answers <- answer{ips, err}
	}()
	select {
	case <-ctx.Done():
		return dest, ctx.Err()
	case found := <-answers:
		if found.err != nil {
			return dest, found.err
		}
		dest.Address = xrayNet.IPAddress(found.ips[dice.Roll(len(found.ips))])
		return dest, nil
	}
}

// nameLeftKey marks a dial of the core's own whose name waits for the route.
type nameLeftKey struct{}

// LookUpForTunnel finds the address of the flow's name before a WireGuard
// outbound of inst takes the flow: xray would ask the module that also answers
// for the direct outbounds, past the tunnel. The module's own queries keep a
// resolver's name unless the hosts know it, and the tunnel's device looks it up,
// as it does the balancer's health check: the device keeps the answer, and a
// lookup of ours in every check would count into the server's delay.
func LookUpForTunnel(ctx context.Context, inst *xrayCore.Instance, handler outbound.Handler, lookup xrayconfig.NameLookup) (context.Context, error) {
	outbounds := xraySession.OutboundsFromContext(ctx)
	if inst == nil || len(outbounds) == 0 || !isWireGuard(handler) {
		return ctx, nil
	}
	flow := outbounds[len(outbounds)-1]
	if !flow.Target.Address.Family().IsDomain() {
		return ctx, nil
	}
	if inbound := xraySession.InboundFromContext(ctx); inbound != nil && xrayconfig.IsResolverTag(inbound.Tag) {
		if address := lookup.ResolverAddress(handler.Tag(), flow.Target.Address.Domain()); address != nil {
			flow.Target.Address = address
		}
		return xraySession.ContextWithContent(ctx, &xraySession.Content{SkipDNSResolve: true}), nil
	}
	if xraySession.SkipDNSResolveFromContext(ctx) && ctx.Value(nameLeftKey{}) == nil {
		return ctx, nil
	}
	found, err := lookUpTarget(ctx, inst, handler, flow.Target)
	flow.Target = found
	return ctx, err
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
	if !activation.Enabled.Load() || inst == nil || tag == "" {
		return
	}
	if fn := outboundDialObserverFor(ctx); fn != nil {
		fn(inst, tag)
	}
}

func TrackFlow(ctx context.Context) (context.Context, func()) {
	if !activation.Enabled.Load() {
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

// IsIdentityError also recognizes handshake failures rendered by Xray's retry wrapper.
func IsIdentityError(err error) bool {
	text := err.Error()
	return strings.Contains(text, "pinnedPeerCertSha256") || strings.Contains(text, "peer cert is invalid") ||
		strings.Contains(text, "x509:") || strings.Contains(text, "REALITY: processed invalid connection")
}

func (e *managedError) SubmitError(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if IsIdentityError(err) {
		e.terminal = owntraffic.Identity
		return
	}
	reason := owntraffic.Reason(err)
	if reason == owntraffic.Destination && e.socket != nil {
		reason = owntraffic.Reason(e.socket)
	}
	if e.terminal != owntraffic.Identity {
		e.terminal = reason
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
