//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// sessionFlows takes a tunnel's flows into one session's engine.
type sessionFlows interface {
	network.TCPConnectionHandler
	tun.PacketHandler
}

// flowSwitch holds new flows while the tunnel stands between engines.
type flowSwitch struct {
	mu      sync.Mutex
	current sessionFlows
	ready   chan struct{}
	packets []waitingPacket
}

type waitingPacket struct {
	ctx      context.Context
	key      netip.AddrPort
	datagram *buf.Buffer
	flow     metadata.Metadata
	replies  func(network.PacketConn) network.PacketWriter
}

var _ tun.Handler = (*flowSwitch)(nil)

func (s *flowSwitch) use(session sessionFlows) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.packets {
		session.NewPacket(p.ctx, p.key, p.datagram, p.flow, p.replies)
	}
	s.packets = nil
	s.current = session
	if s.ready != nil {
		close(s.ready)
		s.ready = nil
	}
}

func (s *flowSwitch) pause() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = nil
	s.ready = make(chan struct{})
}

func (s *flowSwitch) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = nil
	if s.ready != nil {
		close(s.ready)
		s.ready = nil
	}
	for _, p := range s.packets {
		p.datagram.Release()
	}
	s.packets = nil
}

func (s *flowSwitch) NewConnection(ctx context.Context, conn net.Conn, flow metadata.Metadata) error {
	for {
		s.mu.Lock()
		current, ready := s.current, s.ready
		s.mu.Unlock()
		if current != nil {
			return current.NewConnection(ctx, conn, flow)
		}
		if ready == nil {
			_ = conn.Close()
			return errSessionEnded
		}
		select {
		case <-ready:
		case <-ctx.Done():
			_ = conn.Close()
			return ctx.Err()
		}
	}
}

const waitingDatagrams = 1024

func (s *flowSwitch) NewPacket(ctx context.Context, key netip.AddrPort, datagram *buf.Buffer, flow metadata.Metadata, replies func(network.PacketConn) network.PacketWriter) {
	s.mu.Lock()
	current := s.current
	if current != nil {
		s.mu.Unlock()
		current.NewPacket(ctx, key, datagram, flow, replies)
		return
	}
	if s.ready != nil && len(s.packets) < waitingDatagrams {
		s.packets = append(s.packets, waitingPacket{ctx, key, datagram, flow, replies})
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	datagram.Release()
}

// PrepareConnection is asked for ICMP alone on the gVisor stack. No route
// declines the echo request, so the stack drops it: nothing answers a ping the
// exit never carried, and none leaves from the device's own address.
func (s *flowSwitch) PrepareConnection(string, metadata.Socksaddr, metadata.Socksaddr, tun.DirectRouteContext, time.Duration) (tun.DirectRouteDestination, error) {
	return nil, nil
}

func (s *flowSwitch) NewError(_ context.Context, err error) {
	logfmt.Warnf("[tun] %v", err)
}
