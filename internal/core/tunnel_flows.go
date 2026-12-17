//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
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
	// takeDatagram is asked of a session that takes no new flows: it takes the
	// datagram only for a flow it still carries, and says whether it did.
	takeDatagram(key netip.AddrPort, datagram *buf.Buffer, flow metadata.Metadata, replies func(network.PacketConn) network.PacketWriter) bool
}

// flowSwitch hands the stack's flows to the session it points at. A flow stays
// with the session that took it for as long as that session carries it.
type flowSwitch struct {
	mu    sync.Mutex // a change of taker
	taker atomic.Pointer[flowTaker]
}

type flowTaker struct {
	current sessionFlows
	// retired sessions carry flows from before the change to the current one.
	retired []sessionFlows
}

var _ tun.Handler = (*flowSwitch)(nil)

// use points the switch at session. The one before it keeps its flows until
// forget.
func (s *flowSwitch) use(session sessionFlows) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := &flowTaker{current: session}
	if before := s.taker.Load(); before != nil {
		next.retired = append(slices.Clone(before.retired), before.current)
	}
	s.taker.Store(next)
}

func (s *flowSwitch) forget(retired sessionFlows) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.taker.Load()
	s.taker.Store(&flowTaker{
		current: before.current,
		retired: slices.DeleteFunc(slices.Clone(before.retired), func(session sessionFlows) bool { return session == retired }),
	})
}

func (s *flowSwitch) NewConnection(ctx context.Context, conn net.Conn, flow metadata.Metadata) error {
	return s.taker.Load().current.NewConnection(ctx, conn, flow)
}

func (s *flowSwitch) NewPacket(ctx context.Context, key netip.AddrPort, datagram *buf.Buffer, flow metadata.Metadata, replies func(network.PacketConn) network.PacketWriter) {
	taker := s.taker.Load()
	for _, session := range taker.retired {
		if session.takeDatagram(key, datagram, flow, replies) {
			return
		}
	}
	taker.current.NewPacket(ctx, key, datagram, flow, replies)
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
