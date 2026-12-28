//go:build !no_xray

package xraydialer

import (
	"context"
	"crypto/rand"
	"net"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"weak"

	"github.com/glitch-vpn/libglitchcore/internal/vlessencryption"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/xtls/xray-core/app/proxyman"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
	xrayHTTP "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/vless"
	vlessOutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/kcp"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"google.golang.org/protobuf/proto"
)

const instanceSocketPrefix = "glitch-server-socket:"

var instanceSocketDials sync.Map

type instanceSocketDial struct {
	sockets       *InstanceSockets
	route         SocketRoute
	interfaceName string
	hasOptions    bool
	session       bool
	via           string
	alias         string          // the address Xray dials in place of server
	server        xrayNet.Address // nil where Xray dials the server's own
	widestAnswer  int
	mkcp          bool
	echServer     string // the DNS server to ask, for the dial of an ECH lookup
	keepsClient   bool   // Xray builds one client for all of the stream's flows
	hysteria      *hysteriaKey
	plainVLESS    bool // with no VLESS encryption
	inTheClear    bool // and no TLS or REALITY either: for a private server alone
	serversOnly   bool // an ECH lookup is refused
}

// SocketRoute is asked before each socket of an instance is opened, whichever
// transport opens it: where to dial, for a name the system must not be asked,
// and the interface to bind the socket to, "" for none. An error refuses the
// dial.
type SocketRoute func(ctx context.Context, destination xrayNet.Destination) (dialed xrayNet.Destination, interfaceName string, err error)

// InstanceSockets holds the sockets one xray instance dials under its own tags.
type InstanceSockets struct {
	mu          sync.Mutex
	dials       context.Context
	cancelDials context.CancelFunc
	next        uint64
	conns       map[uint64]func()
	markers     []string
	sudoku      []string // the passwords of its sudoku masks
	echLists    map[echQuestion]*echList
	run         *InstanceSockets // of the pings whose ECH lists it shares, nil for its own
	managed     []*managedSocket
	direct      *InstanceSockets // kept across server-connection resets
	instance    atomic.Pointer[xrayCore.Instance]
	hops        sync.WaitGroup
}

// BindSessionSockets marks the sockets of the session's server dials, and of
// the outbounds that carry the app's own traffic, as the session's: each is
// dialed the way servers says for its tag. The direct outbounds' sockets are dialed the way
// direct says and stay open through Reset. A nil route leaves the socket's
// routing to its stream options.
func BindSessionSockets(cfg *xrayCore.Config, res *xrayconfig.BuildResult, servers func(tag string) SocketRoute, direct SocketRoute) (*InstanceSockets, error) {
	s := newInstanceSockets()
	err := s.markOutbounds(cfg, instanceSocketDial{sockets: s, session: true}, servers, func(tag string) bool {
		_, managed := res.ServerDials[tag]
		return managed || slices.Contains(res.TrafficTags, tag)
	})
	if err == nil {
		s.direct = newInstanceSockets()
		err = s.direct.markOutbounds(cfg, instanceSocketDial{sockets: s.direct, route: direct}, nil, xrayconfig.IsDirectTag)
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// bindProbeSockets marks every outbound's sockets as the instance's own.
func bindProbeSockets(cfg *xrayCore.Config, route SocketRoute, serversOnly bool) (*InstanceSockets, error) {
	s := newInstanceSockets()
	if err := s.markOutbounds(cfg, instanceSocketDial{sockets: s, route: route, serversOnly: serversOnly}, nil, func(string) bool { return true }); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func newInstanceSockets() *InstanceSockets {
	InstallManagedDialer()
	s := &InstanceSockets{conns: make(map[uint64]func()), echLists: make(map[echQuestion]*echList)}
	s.dials, s.cancelDials = context.WithCancel(context.Background())
	return s
}

// markOutbounds gives the sockets of the outbounds that include accepts a tag
// of the instance built from cfg. Close retires the tag: a dial under it, from
// a retry loop that outlives the instance, is refused before it reaches the
// network.
func (s *InstanceSockets) markOutbounds(cfg *xrayCore.Config, dial instanceSocketDial, routes func(tag string) SocketRoute, include func(tag string) bool) error {
	var err error
	for _, ob := range cfg.Outbound {
		selected := include(ob.Tag)
		if !selected && !dial.session {
			continue
		}
		sender := &proxyman.SenderConfig{}
		if ob.SenderSettings != nil {
			msg, err := ob.SenderSettings.GetInstance()
			if err != nil {
				return err
			}
			sender = msg.(*proxyman.SenderConfig)
		}
		if !selected && sender.StreamSettings.GetSocketSettings().GetDialerProxy() == "" {
			continue
		}
		if sender.StreamSettings == nil {
			sender.StreamSettings = &internet.StreamConfig{}
		}
		route := dial
		if routes != nil {
			route.route = routes(ob.Tag)
		}
		// Xray checks its global HTTP/2 cache by destination before
		// dialing. A later hop must never reuse a direct connection.
		if sender.StreamSettings.GetSocketSettings().GetDialerProxy() != "" && ob.ProxySettings.GetType() == serial.GetMessageType(&xrayHTTP.ClientConfig{}) {
			msg, err := ob.ProxySettings.GetInstance()
			if err != nil {
				return err
			}
			proxy := msg.(*xrayHTTP.ClientConfig)
			route.server = proxy.Server.Address.AsAddress()
			route.alias = rand.Text() + ".invalid"
			proxy.Server.Address = xrayNet.NewIPOrDomain(xrayNet.DomainAddress(route.alias))
			ob.ProxySettings = serial.ToTypedMessage(proxy)
		}
		if err := hideWireGuardServer(ob, &route); err != nil {
			return err
		}
		if route.plainVLESS, err = plainVLESS(ob); err != nil {
			return err
		}
		if err := s.markStream(sender.StreamSettings, route); err != nil {
			return err
		}
		ob.SenderSettings = serial.ToTypedMessage(sender)
	}
	return nil
}

// An address no server has.
const wireGuardAlias = "192.0.2.1"

// hideWireGuardServer gives the device an address in place of its server's name.
// Before the first dial the device looks a name up itself: outside the relay in
// front of it, or through the very tunnel that waits for the answer.
func hideWireGuardServer(ob *xrayCore.OutboundHandlerConfig, dial *instanceSocketDial) error {
	if ob.ProxySettings.GetType() != serial.GetMessageType(&wireguard.DeviceConfig{}) {
		return nil
	}
	msg, err := ob.ProxySettings.GetInstance()
	if err != nil {
		return err
	}
	device := msg.(*wireguard.DeviceConfig)
	for _, peer := range device.Peers {
		host, port, err := net.SplitHostPort(peer.Endpoint)
		if err != nil {
			return err
		}
		if net.ParseIP(host) != nil {
			continue
		}
		dial.alias, dial.server = wireGuardAlias, xrayNet.DomainAddress(host)
		peer.Endpoint = net.JoinHostPort(wireGuardAlias, port)
	}
	ob.ProxySettings = serial.ToTypedMessage(device)
	return nil
}

func plainVLESS(ob *xrayCore.OutboundHandlerConfig) (bool, error) {
	if ob.ProxySettings.GetType() != serial.GetMessageType(&vlessOutbound.Config{}) {
		return false, nil
	}
	msg, err := ob.ProxySettings.GetInstance()
	if err != nil {
		return false, err
	}
	account, err := msg.(*vlessOutbound.Config).GetVnext().GetUser().GetAccount().GetInstance()
	if err != nil {
		return false, err
	}
	encryption := account.(*vless.Account).Encryption
	return encryption == "" || encryption == vlessencryption.None, nil
}

func (dial instanceSocketDial) reveal(dst xrayNet.Destination) xrayNet.Destination {
	if dial.server != nil && dst.Address.String() == dial.alias {
		dst.Address = dial.server
	}
	return dst
}

func (s *InstanceSockets) markStream(stream *internet.StreamConfig, dial instanceSocketDial) error {
	passwords, err := useSudokuTables(stream)
	if err != nil {
		return err
	}
	s.sudoku = append(s.sudoku, passwords...)
	opts := stream.SocketSettings
	if dial.widestAnswer, err = xrayconfig.WidestAnswer(stream); err != nil {
		return err
	}
	dial.inTheClear = dial.plainVLESS && stream.SecurityType == ""
	transport := stream.GetEffectiveProtocol()
	dial.mkcp = transport == kcp.ProtocolName
	if entry, ok := managedSockets.Load(opts.GetInterface()); ok {
		socket := entry.(*managedSocket)
		socket.marked.Store(&dial)
		s.managed = append(s.managed, socket)
	} else {
		if opts != nil {
			dial.via, opts.DialerProxy = opts.DialerProxy, ""
		}
		dial.interfaceName, dial.hasOptions = opts.GetInterface(), opts != nil
		dial.keepsClient = transport == "splithttp" || transport == hysteriaTransport
		if transport == hysteriaTransport {
			dial.hysteria = &hysteriaKey{sockets: s, dialing: make(chan struct{}, 1)}
		}
		if opts == nil {
			opts = &internet.SocketConfig{}
			stream.SocketSettings = opts
		}
		opts.Interface = s.newMarker(dial)
		if err := s.markECHLookup(stream, dial); err != nil {
			return err
		}
	}
	for _, transport := range stream.TransportSettings {
		if transport.ProtocolName != "splithttp" {
			continue
		}
		msg, err := transport.Settings.GetInstance()
		if err != nil {
			return err
		}
		settings := msg.(*splithttp.Config)
		if settings.DownloadSettings != nil {
			if err := s.markStream(settings.DownloadSettings, dial); err != nil {
				return err
			}
			transport.Settings = serial.ToTypedMessage(settings)
		}
	}
	return nil
}

// newMarker names dial in a stream's options, which also reach transport redials
// with detached contexts.
func (s *InstanceSockets) newMarker(dial instanceSocketDial) string {
	marker := instanceSocketPrefix + strconv.FormatUint(managedSocketID.Add(1), 10)
	instanceSocketDials.Store(marker, dial)
	s.markers = append(s.markers, marker)
	return marker
}

func (s *InstanceSockets) Reset() {
	s.closeSockets(false)
	for _, managed := range s.managed {
		managed.reset()
	}
}

// Close retires the tags and closes every socket still open under them, one
// after another.
func (s *InstanceSockets) Close() {
	if s.direct != nil {
		s.direct.Close()
	}
	for _, marker := range s.markers {
		instanceSocketDials.Delete(marker)
	}
	s.closeSockets(true)
	leaveSudokuTables(s.sudoku)
	s.sudoku = nil
}

// currentDials ends when the sockets dialed now are closed.
func (s *InstanceSockets) currentDials() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dials
}

func (s *InstanceSockets) closeSockets(final bool) {
	s.mu.Lock()
	if s.conns == nil {
		s.mu.Unlock()
		return
	}
	s.cancelDials()
	s.askECHAnew()
	conns := s.conns
	s.conns = nil
	if !final {
		s.conns = make(map[uint64]func())
		s.dials, s.cancelDials = context.WithCancel(context.Background())
	}
	s.mu.Unlock()
	for _, closeSocket := range conns {
		closeSocket()
	}
}

func (d *managedSystemDialer) dialInstance(ctx context.Context, src xrayNet.Address, dst xrayNet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	entry, ok := instanceSocketDials.Load(opts.Interface)
	if !ok {
		sweep.refused(opts.Interface)
		return nil, net.ErrClosed
	}
	marked := entry.(instanceSocketDial)
	if marked.echServer != "" {
		return d.answerECHLookup(marked, opts), nil
	}
	if marked.hysteria != nil && !marked.hysteria.stillGood() {
		return nil, errECHKeyReplaced
	}
	return d.dialMarked(ctx, src, dst, opts, marked)
}

func (d *managedSystemDialer) dialMarked(ctx context.Context, src xrayNet.Address, dst xrayNet.Destination, opts *internet.SocketConfig, marked instanceSocketDial) (net.Conn, error) {
	dst = marked.reveal(dst)
	if marked.via != "" {
		conn, err := marked.sockets.dialSessionHop(ctx, dst, marked.via)
		if err == nil && (marked.widestAnswer > 0 || marked.mkcp) && dst.Network == xrayNet.Network_UDP {
			return &xrayNet.PacketConnWrapper{
				PacketConn: marked.packets(&internet.FakePacketConn{Conn: conn}, nil),
				Dest:       &net.UDPAddr{IP: net.IPv4zero},
			}, nil
		}
		return conn, err
	}
	if marked.hasOptions {
		opts = proto.CloneOf(opts)
		opts.Interface = marked.interfaceName
	} else {
		opts = nil
	}
	s := marked.sockets
	dials := s.currentDials()
	if dials.Err() != nil {
		return nil, net.ErrClosed
	}
	if conn, err, handled := xrayconfig.DialRecordQuery(ctx, opts.GetInterface()); handled {
		return conn, err
	}
	dial, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(dials, cancel)
	conn, err := marked.open(dial, &d.DefaultSystemDialer, src, dst, opts)
	stop()
	cancel()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if dials.Err() != nil {
		s.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	switch c := conn.(type) {
	case *net.TCPConn:
		rememberSocket(s, c, (*net.TCPConn).Close)
	case *xrayNet.PacketConnWrapper:
		if udp, ok := c.PacketConn.(*net.UDPConn); ok {
			rememberSocket(s, udp, (*net.UDPConn).Close)
		}
		c.PacketConn = marked.packets(c.PacketConn, c.Dest)
	}
	s.mu.Unlock()
	return conn, nil
}

// packets is a socket as what reads and writes it can bear.
func (dial instanceSocketDial) packets(conn net.PacketConn, server net.Addr) net.PacketConn {
	if dial.alias == wireGuardAlias {
		conn = onePeer{conn, server}
	}
	if dial.widestAnswer > 0 {
		conn = boundedAnswers{conn, dial.widestAnswer}
	}
	if dial.mkcp {
		conn = lossyWrites{conn}
	}
	return conn
}

// onePeer sends to the server, whatever address a hidden name left the writer with.
type onePeer struct {
	net.PacketConn
	server net.Addr
}

func (c onePeer) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.PacketConn.WriteTo(p, c.server)
}

// boundedAnswers drops a datagram longer than its masks may be handed.
type boundedAnswers struct {
	net.PacketConn
	widest int
}

func (c boundedAnswers) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil || n <= c.widest {
			return n, addr, err
		}
	}
}

type socketOpener func(*internet.DefaultSystemDialer, context.Context, xrayNet.Address, xrayNet.Destination, *internet.SocketConfig) (net.Conn, error)

var openSocketHook atomic.Pointer[socketOpener]

// open opens a socket along the dial's route. An interface the stream's own
// options name stands.
func (dial instanceSocketDial) open(ctx context.Context, system *internet.DefaultSystemDialer, src xrayNet.Address, dst xrayNet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	if dial.inTheClear {
		return dial.openPrivate(ctx, system, src, dst, opts)
	}
	return dial.openAt(ctx, system, src, dst, opts)
}

func (dial instanceSocketDial) openAt(ctx context.Context, system *internet.DefaultSystemDialer, src xrayNet.Address, dst xrayNet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	if dial.route != nil {
		dialed, interfaceName, err := dial.route(ctx, dst)
		if err != nil {
			return nil, err
		}
		if dial.inTheClear {
			if err := xrayconfig.RequireVLESSSecurity(dialed.Address.String(), false); err != nil {
				return nil, err
			}
		}
		dst = dialed
		if interfaceName != "" && opts.GetInterface() == "" {
			if opts == nil {
				opts = &internet.SocketConfig{}
			}
			opts.Interface = interfaceName
		}
	}
	if runtime.GOOS == "windows" {
		src = windowsDirectSource(src, dst, opts.GetInterface())
	}
	if open := openSocketHook.Load(); open != nil {
		return (*open)(system, ctx, src, dst, opts)
	}
	return system.Dial(ctx, src, dst, opts)
}

// Track the socket itself so QUIC and Vision retain its native interfaces.
func rememberSocket[T any](s *InstanceSockets, socket *T, closeSocket func(*T) error) {
	ref := weak.Make(socket)
	s.next++
	key := s.next
	s.conns[key] = func() {
		if socket := ref.Value(); socket != nil {
			_ = closeSocket(socket)
		}
	}
	runtime.AddCleanup(socket, func(key uint64) {
		s.mu.Lock()
		delete(s.conns, key)
		s.mu.Unlock()
	}, key)
}
