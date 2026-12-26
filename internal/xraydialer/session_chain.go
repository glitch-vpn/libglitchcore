//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"net"
	"slices"

	"github.com/xtls/xray-core/common"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func (s *InstanceSockets) SetSession(inst *xrayCore.Instance) {
	s.instance.Store(inst)
}

// WaitForHops is called after Close has refused new chain dials.
func (s *InstanceSockets) WaitForHops() {
	s.hops.Wait()
}

// dialContent has the session look a destination up for WireGuard, whose own
// lookup would go to another resolver. Other outbounds pass the name on.
func dialContent(handler outbound.Handler) *session.Content {
	return &session.Content{SkipDNSResolve: !isWireGuard(handler)}
}

func isWireGuard(handler outbound.Handler) bool {
	h, ok := handler.(proxy.GetOutbound)
	if !ok {
		return false
	}
	_, ok = h.GetOutbound().(*wireguard.Handler)
	return ok
}

// Detached transport retries must look up chain hops in their own session.
// Xray's DialSystem consults the process-wide manager before its socket hook
// whenever DialerProxy is set, so the stream marker carries the hop instead.
func (s *InstanceSockets) dialSessionHop(ctx context.Context, dst xrayNet.Destination, via string) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst := s.instance.Load()
	if s.conns == nil || inst == nil {
		return nil, net.ErrClosed
	}
	manager := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	handler := manager.GetHandler(via)
	if handler == nil {
		return nil, errors.New("xray chain hop is missing")
	}
	outbounds := append(slices.Clone(session.OutboundsFromContext(ctx)), &session.Outbound{Target: dst, Tag: via})
	ctx = session.ContextWithOutbounds(context.WithoutCancel(ctx), outbounds)
	// The hop looks the name up at its own end, WireGuard through its tunnel.
	ctx = session.ContextWithContent(ctx, &session.Content{SkipDNSResolve: true})
	uplink, upload := pipe.New(pipe.OptionsFromContext(ctx)...)
	download, downlink := pipe.New(pipe.OptionsFromContext(ctx)...)
	output := cnc.ConnectionOutputMulti(download)
	if dst.Network == xrayNet.Network_UDP {
		output = cnc.ConnectionOutputMultiUDP(download)
	}
	conn := cnc.NewConnection(cnc.ConnectionInputMulti(upload), output,
		cnc.ConnectionOnClose(common.ChainedClosable{upload, downlink}))
	rememberSocket(s, conn.(*cnc.Connection), (*cnc.Connection).Close)
	s.hops.Add(1)
	go func() {
		defer s.hops.Done()
		handler.Dispatch(ctx, &transport.Link{Reader: uplink, Writer: downlink})
	}()
	return conn, nil
}
