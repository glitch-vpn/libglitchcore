//go:build !no_xray

package xraydialer

import (
	"context"
	"net"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"weak"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/xtls/xray-core/app/proxyman"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"google.golang.org/protobuf/proto"
)

const instanceSocketPrefix = "glitch-server-socket:"

var instanceSocketDials sync.Map

type instanceSocketDial struct {
	sockets       *InstanceSockets
	interfaceName string
	hasOptions    bool
}

// ServerRoute is asked before each socket toward a server is opened, whichever
// transport opens it: where to dial, for a name the system must not be asked,
// and the interface to bind the socket to, "" for none. An error refuses the
// dial.
type ServerRoute func(ctx context.Context, server xrayNet.Destination) (dialed xrayNet.Destination, interfaceName string, err error)

// InstanceSockets holds the sockets one xray instance dials under its own tags.
type InstanceSockets struct {
	route       ServerRoute // nil leaves a socket to its stream's own options
	mu          sync.Mutex
	dials       context.Context
	cancelDials context.CancelFunc
	next        uint64
	conns       map[uint64]func()
	markers     []string
	managed     []*managedSocket
}

// BindSessionSockets marks the sockets of the session's server dials, and of
// the outbounds that carry the app's own traffic, as the session's. Each is
// dialed the way route says.
func BindSessionSockets(cfg *xrayCore.Config, res *xrayconfig.BuildResult, route ServerRoute) (*InstanceSockets, error) {
	return bindSockets(cfg, route, func(tag string) bool {
		_, managed := res.ServerDials[tag]
		return managed || slices.Contains(res.TrafficTags, tag)
	})
}

// bindProbeSockets marks every outbound's sockets as the instance's own.
func bindProbeSockets(cfg *xrayCore.Config) (*InstanceSockets, error) {
	return bindSockets(cfg, nil, func(string) bool { return true })
}

// bindSockets gives the sockets of the outbounds that include accepts a tag
// of the instance built from cfg. Closing the returned value retires the tag:
// a dial under it, from a retry loop that outlives the instance, is refused
// before it reaches the network.
func bindSockets(cfg *xrayCore.Config, route ServerRoute, include func(tag string) bool) (*InstanceSockets, error) {
	InstallManagedDialer()
	s := &InstanceSockets{route: route, conns: make(map[uint64]func())}
	s.dials, s.cancelDials = context.WithCancel(context.Background())
	for _, ob := range cfg.Outbound {
		if !include(ob.Tag) {
			continue
		}
		sender := &proxyman.SenderConfig{}
		if ob.SenderSettings != nil {
			msg, err := ob.SenderSettings.GetInstance()
			if err != nil {
				s.Close()
				return nil, err
			}
			sender = msg.(*proxyman.SenderConfig)
		}
		if sender.StreamSettings == nil {
			sender.StreamSettings = &internet.StreamConfig{}
		}
		if err := s.markStream(sender.StreamSettings); err != nil {
			s.Close()
			return nil, err
		}
		ob.SenderSettings = serial.ToTypedMessage(sender)
	}
	return s, nil
}

func (s *InstanceSockets) markStream(stream *internet.StreamConfig) error {
	opts := stream.SocketSettings
	if entry, ok := managedSockets.Load(opts.GetInterface()); ok {
		s.managed = append(s.managed, entry.(*managedSocket))
	} else {
		// A stream's options also reach transport redials with detached contexts.
		marker := instanceSocketPrefix + strconv.FormatUint(managedSocketID.Add(1), 10)
		instanceSocketDials.Store(marker, instanceSocketDial{s, opts.GetInterface(), opts != nil})
		s.markers = append(s.markers, marker)
		if opts == nil {
			opts = &internet.SocketConfig{}
			stream.SocketSettings = opts
		}
		opts.Interface = marker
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
			if err := s.markStream(settings.DownloadSettings); err != nil {
				return err
			}
			transport.Settings = serial.ToTypedMessage(settings)
		}
	}
	return nil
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
	for _, marker := range s.markers {
		instanceSocketDials.Delete(marker)
	}
	s.closeSockets(true)
}

func (s *InstanceSockets) closeSockets(final bool) {
	s.mu.Lock()
	if s.conns == nil {
		s.mu.Unlock()
		return
	}
	s.cancelDials()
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
	if marked.hasOptions {
		opts = proto.CloneOf(opts)
		opts.Interface = marked.interfaceName
	} else {
		opts = nil
	}
	s := marked.sockets
	s.mu.Lock()
	dials := s.dials
	s.mu.Unlock()
	if dials.Err() != nil {
		return nil, net.ErrClosed
	}
	if conn, err, handled := xrayconfig.DialRecordQuery(ctx, opts.GetInterface()); handled {
		return conn, err
	}
	dial, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(dials, cancel)
	conn, err := s.dialServer(dial, &d.DefaultSystemDialer, src, dst, opts)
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
	}
	s.mu.Unlock()
	return conn, nil
}

// openServerSocket is a variable for the tests, which look at what it is given.
var openServerSocket = (*internet.DefaultSystemDialer).Dial

// dialServer opens a socket along the instance's route. An interface the
// stream's own options name stands.
func (s *InstanceSockets) dialServer(ctx context.Context, system *internet.DefaultSystemDialer, src xrayNet.Address, dst xrayNet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	if s.route != nil {
		dialed, interfaceName, err := s.route(ctx, dst)
		if err != nil {
			return nil, err
		}
		dst = dialed
		if interfaceName != "" && opts.GetInterface() == "" {
			if opts == nil {
				opts = &internet.SocketConfig{}
			}
			opts.Interface = interfaceName
		}
	}
	return openServerSocket(system, ctx, src, dst, opts)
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
