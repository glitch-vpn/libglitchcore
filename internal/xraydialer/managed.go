//go:build !no_xray

package xraydialer

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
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
)

// EnableManagedSockets must run during initialization, before xray can dial.
var EnableManagedSockets = sync.OnceFunc(func() {
	internet.UseAlternativeSystemDialer(&managedSystemDialer{})
	managedSocketsEnabled.Store(true)
})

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
	if tracker, _ := ctx.Value(managedErrorKey{}).(*managedError); tracker != nil {
		tracker.recordSocketAttempt(err)
	}
	if err == nil && dst.Network == xrayNet.Network_UDP {
		pkt := newManagedPacketConn(conn, dst.NetAddr())
		return &xrayNet.PacketConnWrapper{PacketConn: pkt, Dest: pkt.remote}, nil
	}
	return conn, err
}

// The marker survives transport-owned redials that discard the caller's context.
func registerManagedSocket(dial owntraffic.Dial, closeWithCaller bool) (string, func()) {
	key := managedSocketPrefix + strconv.FormatUint(managedSocketID.Add(1), 10)
	ctx, cancel := context.WithCancel(context.Background())
	socket := &managedSocket{dial: dial, closeWithCaller: closeWithCaller, ctx: ctx, cancel: cancel, conns: make(map[*socketConn]struct{})}
	managedSockets.Store(key, socket)
	return key, func() {
		managedSockets.Delete(key)
		socket.close()
	}
}

type managedSocket struct {
	dial            owntraffic.Dial
	closeWithCaller bool
	ctx             context.Context
	cancel          context.CancelFunc
	mu              sync.Mutex
	conns           map[*socketConn]struct{}
}

func (s *managedSocket) connect(caller context.Context, network, addr string) (*socketConn, error) {
	if s.ctx.Err() != nil {
		return nil, owntraffic.Stale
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
		stop := stopClose
		s.mu.Unlock()
		stop()
	})
	s.conns[conn] = struct{}{}
	if s.closeWithCaller {
		// xray's raw TLS dial does not close the socket on handshake failure.
		stopClose = context.AfterFunc(caller, func() { conn.Close() })
	}
	s.mu.Unlock()
	return conn, nil
}

func (s *managedSocket) close() {
	s.cancel()
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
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
		}
		raw := ob.StreamSetting == nil || ob.StreamSetting.Network == nil ||
			*ob.StreamSetting.Network == "raw" || *ob.StreamSetting.Network == "tcp"
		marker, drop := registerManagedSocket(dial, raw)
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
			dlMarker, dlDrop = registerManagedSocket(bind(dlTarget), false)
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
	for _, ip := range endpoint.Addresses {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		conn, err := dial(ctx, network, netip.AddrPortFrom(ip, uint16(port)).String())
		if err == nil && conn != nil {
			return conn, nil
		}
		if conn != nil {
			conn.Close()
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
	retried  atomic.Bool
}

type managedErrorKey struct{}

func AllowEndpointRetry(ctx context.Context) bool {
	tracker, _ := ctx.Value(managedErrorKey{}).(*managedError)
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
	tracker := &managedError{}
	ctx = context.WithValue(ctx, managedErrorKey{}, tracker)
	conn, err := Dial(xraySession.TrackedConnectionError(ctx, tracker), inst, outboundTag, network, addr)
	if err != nil {
		return nil, err
	}
	return managedConn{Conn: conn, tracker: tracker}, nil
}

func DialManagedTCP(ctx context.Context, inst *xrayCore.Instance, outboundTag, addr string) (net.Conn, error) {
	return DialManaged(ctx, inst, outboundTag, "tcp", addr)
}
