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

const managedSocketPrefix = "glitch-own-traffic:"

var (
	managedSocketID       atomic.Uint64
	managedSockets        sync.Map
	managedSocketsEnabled atomic.Bool
	flowTrackers          sync.Map
	pendingHTTPByAddr     sync.Map
)

var (
	managedDialerMu     sync.Mutex
	managedDialerRef    int
	installSystemDialer = sync.OnceFunc(func() {
		internet.UseAlternativeSystemDialer(&managedSystemDialer{})
	})
)

// EnableManagedSockets installs xray's managed system dialer once and enables
// managed sockets.
func EnableManagedSockets() {
	managedDialerMu.Lock()
	installSystemDialer()
	managedDialerRef++
	managedSocketsEnabled.Store(true)
	managedDialerMu.Unlock()
}

// DisableManagedSockets balances EnableManagedSockets and disables managed
// sockets when none remain active.
func DisableManagedSockets() {
	managedDialerMu.Lock()
	if managedDialerRef > 0 {
		managedDialerRef--
		if managedDialerRef == 0 {
			managedSocketsEnabled.Store(false)
		}
	}
	managedDialerMu.Unlock()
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
		conn.registerPendingAddr(pkt.local, pkt.remote)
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
		conn.detachFromOwner()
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
		if s.requireHTTPGotConn {
			conn.mu.Lock()
			conn.owner = tracker
			conn.dialCtx = caller
			conn.mu.Unlock()
			if network == "tcp" {
				conn.tlsObs = newTLSHandshakeObserver(conn.detachFromOwner)
			}
			if !tracker.addHTTPSocket(conn) {
				conn.abandonFromOwner()
			}
		} else {
			conn.mu.Lock()
			conn.owner = tracker
			conn.mu.Unlock()
			tracker.addSocket(conn)
		}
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

type connAddrKey struct {
	local  netip.AddrPort
	remote netip.AddrPort
}

func connAddrKeyFor(local, remote net.Addr) (connAddrKey, bool) {
	l, lok := addrPortOf(local)
	r, rok := addrPortOf(remote)
	if !lok || !rok || l.Port() == 0 {
		return connAddrKey{}, false
	}
	return connAddrKey{local: l, remote: r}, true
}

func addrPortOf(addr net.Addr) (netip.AddrPort, bool) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return netip.AddrPort{}, false
		}
		if ap := a.AddrPort(); ap.IsValid() {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
		}
	case *net.TCPAddr:
		if a == nil {
			return netip.AddrPort{}, false
		}
		if ap := a.AddrPort(); ap.IsValid() {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
		}
	}
	if addr == nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

type socketConn struct {
	net.Conn
	release   func()
	mu        sync.Mutex
	owner     *managedError
	dialCtx   context.Context
	addrKey   connAddrKey
	hasAddr   bool
	abandoned atomic.Bool
	tlsObs    *tlsHandshakeObserver
}

func (c *socketConn) registerPendingAddr(local, remote net.Addr) {
	key, ok := connAddrKeyFor(local, remote)
	if !ok {
		return
	}
	c.mu.Lock()
	if c.owner == nil {
		c.mu.Unlock()
		return
	}
	c.addrKey = key
	c.hasAddr = true
	c.mu.Unlock()
	pendingHTTPByAddr.Store(key, c)
}

func (c *socketConn) detachFromOwner() {
	c.mu.Lock()
	owner := c.owner
	c.owner = nil
	c.dialCtx = nil
	hasAddr := c.hasAddr
	addrKey := c.addrKey
	c.hasAddr = false
	c.mu.Unlock()
	if hasAddr {
		pendingHTTPByAddr.CompareAndDelete(addrKey, c)
	}
	if owner != nil {
		owner.removeSocket(c)
	}
}

func (c *socketConn) abandonFromOwner() {
	c.abandoned.Store(true)
	c.detachFromOwner()
}

func (c *socketConn) dialAlive() bool {
	c.mu.Lock()
	ctx := c.dialCtx
	c.mu.Unlock()
	return ctx != nil && ctx.Err() == nil
}

func (c *socketConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.tlsObs != nil && !c.tlsObs.done.Load() {
		c.tlsObs.onRead(p[:n])
	}
	return n, err
}

func (c *socketConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.tlsObs != nil && !c.tlsObs.done.Load() {
		if c.tlsObs.onWrite(p[:n], err == nil) && c.abandoned.Load() {
			_ = c.Close()
		}
	}
	return n, err
}

func (c *socketConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// Implement xray's finalmask.TcpMaskConn so XTLS Vision unwraps to the raw *net.TCPConn for splice.
func (*socketConn) TcpMaskConn()        {}
func (c *socketConn) RawConn() net.Conn { return c.Conn }
func (*socketConn) Splice() bool        { return true }

var tls13HelloRetryRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

type tlsRecordReader struct {
	hdr     [5]byte
	hdrLen  int
	recType byte
	recLen  int
	rem     int
}

func (r *tlsRecordReader) feed(p []byte, onRecord func(recType byte, recLen int, chunk []byte, recordEnd bool) bool) bool {
	for len(p) > 0 {
		if r.rem == 0 {
			take := min(5-r.hdrLen, len(p))
			copy(r.hdr[r.hdrLen:], p[:take])
			r.hdrLen += take
			p = p[take:]
			if r.hdrLen < 5 {
				return true
			}
			recType := r.hdr[0]
			verMaj, verMin := r.hdr[1], r.hdr[2]
			recLen := int(r.hdr[3])<<8 | int(r.hdr[4])
			if recType < 0x14 || recType > 0x17 || verMaj != 0x03 || verMin > 0x04 || recLen > 18432 {
				return false
			}
			r.hdrLen = 0
			r.recType = recType
			r.recLen = recLen
			r.rem = recLen
			if recLen == 0 {
				if !onRecord(recType, 0, nil, true) {
					return true
				}
				continue
			}
		}
		take := min(r.rem, len(p))
		chunk := p[:take]
		p = p[take:]
		r.rem -= take
		if !onRecord(r.recType, r.recLen, chunk, r.rem == 0) {
			return true
		}
	}
	return true
}

type tlsHandshakeObserver struct {
	done              atomic.Bool
	mu                sync.Mutex
	version           uint16
	sawServerAppData  bool
	clientCCS         bool
	clientCCSFinished bool
	serverCCS         bool
	serverCCSFinished bool
	clientRec         tlsRecordReader
	serverRec         tlsRecordReader
	serverHelloBuf    []byte
	onComplete        func()
}

func newTLSHandshakeObserver(onComplete func()) *tlsHandshakeObserver {
	return &tlsHandshakeObserver{onComplete: onComplete}
}

func (o *tlsHandshakeObserver) onRead(p []byte) {
	completed := false
	o.mu.Lock()
	if !o.done.Load() {
		ok := o.serverRec.feed(p, func(recType byte, _ int, chunk []byte, recordEnd bool) bool {
			switch recType {
			case 0x16:
				if o.version == 0 {
					if len(o.serverHelloBuf)+len(chunk) > 16384 {
						o.done.Store(true)
						o.serverHelloBuf = nil
						return false
					}
					o.serverHelloBuf = append(o.serverHelloBuf, chunk...)
					ver, decided, rem := parseServerHelloVersion(o.serverHelloBuf)
					o.serverHelloBuf = rem
					if decided {
						if ver == 0 {
							o.done.Store(true)
							return false
						}
						o.version = ver
						o.serverHelloBuf = nil
					}
				} else if o.version == 0x0303 && o.serverCCS && recordEnd {
					o.serverCCSFinished = true
					if o.clientCCSFinished {
						o.done.Store(true)
						completed = true
						return false
					}
				}
			case 0x14:
				if o.version == 0x0303 && recordEnd {
					o.serverCCS = true
				}
			case 0x17:
				if o.version == 0x0304 && recordEnd {
					o.sawServerAppData = true
				}
			case 0x15:
				if recordEnd {
					o.done.Store(true)
					o.serverHelloBuf = nil
					return false
				}
			}
			return true
		})
		if !ok {
			o.done.Store(true)
			o.serverHelloBuf = nil
		}
	}
	o.mu.Unlock()
	if completed && o.onComplete != nil {
		o.onComplete()
	}
}

func (o *tlsHandshakeObserver) onWrite(p []byte, writeOK bool) bool {
	completed := false
	alertSent := false
	o.mu.Lock()
	if !o.done.Load() {
		ok := o.clientRec.feed(p, func(recType byte, recLen int, _ []byte, recordEnd bool) bool {
			switch recType {
			case 0x15:
				if recordEnd {
					o.done.Store(true)
					alertSent = true
					return false
				}
			case 0x14:
				if o.version == 0x0303 && recordEnd {
					o.clientCCS = true
				}
			case 0x16:
				if o.version == 0x0303 && o.clientCCS && recordEnd {
					o.clientCCSFinished = true
					if o.serverCCSFinished && writeOK {
						o.done.Store(true)
						completed = true
						return false
					}
				}
			case 0x17:
				if o.version == 0x0304 && o.sawServerAppData && recordEnd {
					o.done.Store(true)
					if recLen <= 24 {
						alertSent = true
					} else if writeOK {
						completed = true
					}
					return false
				}
			}
			return true
		})
		if !ok {
			o.done.Store(true)
		}
	}
	o.mu.Unlock()
	if completed && o.onComplete != nil {
		o.onComplete()
	}
	return alertSent
}

func parseServerHelloVersion(buf []byte) (version uint16, decided bool, rem []byte) {
	for len(buf) >= 4 {
		msgType := buf[0]
		msgLen := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
		if len(buf) < 4+msgLen {
			return 0, false, buf
		}
		body := buf[4 : 4+msgLen]
		buf = buf[4+msgLen:]
		if msgType != 0x02 {
			continue
		}
		if len(body) < 35 {
			return 0, true, nil
		}
		if [32]byte(body[2:34]) == tls13HelloRetryRandom {
			continue
		}
		sidLen := int(body[34])
		pos := 35 + sidLen + 3
		if pos > len(body) {
			return 0, true, nil
		}
		ver := uint16(0x0303)
		if pos+2 <= len(body) {
			extLen := int(body[pos])<<8 | int(body[pos+1])
			pos += 2
			extEnd := min(pos+extLen, len(body))
			for pos+4 <= extEnd {
				extType := uint16(body[pos])<<8 | uint16(body[pos+1])
				eLen := int(body[pos+2])<<8 | int(body[pos+3])
				pos += 4
				if pos+eLen > extEnd {
					break
				}
				if extType == 0x002b && eLen == 2 && body[pos] == 0x03 && body[pos+1] == 0x04 {
					ver = 0x0304
					break
				}
				pos += eLen
			}
		}
		return ver, true, nil
	}
	return 0, false, buf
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
		if ob.StreamSetting.Security == "" || ob.StreamSetting.Security == "none" {
			return socketPolicy{sharedTransport: true}
		}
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
	failed         bool
	finished       bool
	sockets        map[*socketConn]bool
	flowID         xrayCtx.ID
	dialObserver   func(*xrayCore.Instance, string)
	recursionGuard any
	flowDone       <-chan struct{}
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
		flowDone:       ctx.Done(),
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
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: releaseHTTPConn,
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

func releaseHTTPConn(info httptrace.GotConnInfo) {
	if sc := unwrapSocketConn(info.Conn); sc != nil {
		sc.detachFromOwner()
		return
	}
	if info.Conn == nil {
		return
	}
	if key, ok := connAddrKeyFor(info.Conn.LocalAddr(), info.Conn.RemoteAddr()); ok {
		if v, ok := pendingHTTPByAddr.Load(key); ok {
			v.(*socketConn).detachFromOwner()
		}
	}
}

func (e *managedError) isCanceled() bool {
	if e.flowDone == nil {
		return false
	}
	select {
	case <-e.flowDone:
		return true
	default:
		return false
	}
}

func isContextErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	text := err.Error()
	return strings.Contains(text, context.Canceled.Error()) || strings.Contains(text, context.DeadlineExceeded.Error())
}

func (e *managedError) drainSocketsLocked(closeNonHTTP, flowCanceled bool) (toClose, toAbandon []*socketConn) {
	for conn, needsGotConn := range e.sockets {
		if !needsGotConn {
			if closeNonHTTP {
				toClose = append(toClose, conn)
			}
			continue
		}
		if flowCanceled && conn.dialAlive() {
			toAbandon = append(toAbandon, conn)
			continue
		}
		toClose = append(toClose, conn)
	}
	e.sockets = nil
	return toClose, toAbandon
}

func finishDrainedSockets(toClose, toAbandon []*socketConn) {
	for _, conn := range toAbandon {
		conn.abandonFromOwner()
	}
	for _, conn := range toClose {
		_ = conn.Close()
	}
}

func (e *managedError) finish() {
	if e.flowID != 0 {
		flowTrackers.CompareAndDelete(e.flowID, e)
	}
	e.mu.Lock()
	e.finished = true
	toClose, toAbandon := e.drainSocketsLocked(false, e.isCanceled())
	e.mu.Unlock()
	finishDrainedSockets(toClose, toAbandon)
}

func (e *managedError) addSocket(conn *socketConn) {
	e.mu.Lock()
	failed := e.failed
	if !failed {
		if e.sockets == nil {
			e.sockets = make(map[*socketConn]bool)
		}
		e.sockets[conn] = false
	}
	e.mu.Unlock()
	if failed {
		_ = conn.Close()
	}
}

func (e *managedError) addHTTPSocket(conn *socketConn) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failed || e.finished {
		return false
	}
	if e.sockets == nil {
		e.sockets = make(map[*socketConn]bool)
	}
	e.sockets[conn] = true
	return true
}

func (e *managedError) removeSocket(conn *socketConn) {
	e.mu.Lock()
	delete(e.sockets, conn)
	e.mu.Unlock()
}

func (e *managedError) closeSockets(err error) {
	e.mu.Lock()
	e.failed = true
	toClose, toAbandon := e.drainSocketsLocked(true, e.isCanceled() || isContextErr(err))
	e.mu.Unlock()
	finishDrainedSockets(toClose, toAbandon)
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
	toClose, toAbandon := e.drainSocketsLocked(true, e.isCanceled() || isContextErr(err))
	e.mu.Unlock()
	finishDrainedSockets(toClose, toAbandon)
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
		tracker.closeSockets(err)
		tracker.finish()
		return nil, err
	}
	return managedConn{Conn: conn, tracker: tracker}, nil
}

func DialManagedTCP(ctx context.Context, inst *xrayCore.Instance, outboundTag, addr string) (net.Conn, error) {
	return DialManaged(ctx, inst, outboundTag, "tcp", addr)
}
