//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"context"
	"net"
	"net/netip"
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
}

// flowSwitch hands the stack's flows to the session it points at. A TCP
// connection stays with the session that took it; a datagram goes to the one
// pointed at when it arrives.
type flowSwitch struct {
	session atomic.Pointer[sessionFlows]
}

var _ tun.Handler = (*flowSwitch)(nil)

func (s *flowSwitch) use(session sessionFlows) { s.session.Store(&session) }

func (s *flowSwitch) NewConnection(ctx context.Context, conn net.Conn, flow metadata.Metadata) error {
	return (*s.session.Load()).NewConnection(ctx, conn, flow)
}

func (s *flowSwitch) NewPacket(ctx context.Context, key netip.AddrPort, datagram *buf.Buffer, flow metadata.Metadata, replies func(network.PacketConn) network.PacketWriter) {
	(*s.session.Load()).NewPacket(ctx, key, datagram, flow, replies)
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
