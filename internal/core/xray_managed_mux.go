//go:build !no_xray

package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	xrayOutbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
	vlessOutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	vmessOutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

type xrayMuxTag struct {
	tag       string
	bypassUDP bool
}

func attachXrayMultiplex(inst *xrayCore.Instance, managed []string, mux []xrayMuxTag) error {
	if len(managed) == 0 && len(mux) == 0 {
		return nil
	}
	manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok {
		return errors.New("xray instance has no outbound manager")
	}
	type options struct{ managed, configured, bypassUDP bool }
	tags := make(map[string]options, len(managed)+len(mux))
	for _, tag := range managed {
		tags[tag] = options{managed: true}
	}
	for _, entry := range mux {
		tags[entry.tag] = options{managed: tags[entry.tag].managed, configured: true, bypassUDP: entry.bypassUDP}
	}
	ctx := context.Background()
	for tag, opts := range tags {
		handler, ok := manager.GetHandler(tag).(*xrayOutbound.Handler)
		if !ok {
			continue
		}
		settings, err := handler.ProxySettings().GetInstance()
		if err != nil {
			return err
		}
		var multiplex *vless.Multiplex
		if config, ok := settings.(interface{ GetMultiplex() *vless.Multiplex }); ok {
			multiplex = config.GetMultiplex()
		}
		if multiplex == nil && !opts.configured || multiplex != nil && !opts.managed && !opts.bypassUDP {
			continue
		}
		wrapped := &managedMuxHandler{Handler: handler, instance: inst, settings: multiplex, managed: opts.managed}
		if multiplex != nil && opts.bypassUDP {
			plain, err := xrayCore.CreateObject(inst, &xrayCore.OutboundHandlerConfig{
				Tag: tag, SenderSettings: handler.SenderSettings(),
				ProxySettings: serial.ToTypedMessage(withXrayMux(settings, nil)),
			})
			if err != nil {
				return err
			}
			wrapped.plain = plain.(*xrayOutbound.Handler)
		}
		if err := manager.RemoveHandler(ctx, tag); err != nil {
			if wrapped.plain != nil {
				_ = wrapped.plain.Close()
			}
			return err
		}
		if err := manager.AddHandler(ctx, wrapped); err != nil {
			_ = wrapped.Close()
			return err
		}
	}
	return nil
}

type managedMuxHandler struct {
	*xrayOutbound.Handler
	instance *xrayCore.Instance
	settings *vless.Multiplex
	plain    *xrayOutbound.Handler
	managed  bool
	tcp, udp managedMuxPool
}

func (h *managedMuxHandler) Dispatch(ctx context.Context, link *transport.Link) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if h.settings == nil {
		// The legacy UDP/443 reject applied even with no active pools.
		if ob.Target.Network == xrayNet.Network_UDP && ob.Target.Port == 443 {
			session.SubmitOutboundErrorToOriginator(ctx, errors.New("XUDP rejected UDP/443 traffic"))
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
			return
		}
		h.Handler.Dispatch(ctx, link)
		return
	}
	pool, limit := &h.tcp, h.settings.Concurrency
	if ob.Target.Network == xrayNet.Network_UDP {
		if ob.Target.Port == 443 && h.settings.XudpProxyUDP443 != "allow" {
			h.Handler.Dispatch(ctx, link)
			return
		}
		if h.plain != nil {
			h.plain.Dispatch(ctx, link)
			return
		}
		if h.settings.XudpConcurrency > 0 {
			pool, limit = &h.udp, h.settings.XudpConcurrency
		}
	}
	if !h.managed || limit <= 0 {
		h.Handler.Dispatch(ctx, link)
		return
	}

	attribution := dialAttribution(ctx)
	lane, err := pool.acquire(h, attribution, limit, pool == &h.udp)
	if err != nil {
		session.SubmitOutboundErrorToOriginator(ctx, muxCarrierFailure(err))
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return
	}
	defer pool.release(lane, attribution)
	reader, writer := link.Reader, link.Writer
	if ob.Target.Network == xrayNet.Network_UDP && ob.OriginalTarget.Address != nil && ob.OriginalTarget.Address != ob.Target.Address {
		link = &transport.Link{
			Reader: &buf.EndpointOverrideReader{Reader: reader, Dest: ob.Target.Address, OriginalDest: ob.OriginalTarget.Address},
			Writer: &buf.EndpointOverrideWriter{Writer: writer, Dest: ob.Target.Address, OriginalDest: ob.OriginalTarget.Address},
		}
	}
	err = lane.proxy.Process(ctx, link, lane)
	defer common.Interrupt(reader)
	var completion interface{ DeferWriterClose() bool }
	switch {
	case errors.As(err, &completion) && completion.DeferWriterClose():
		go common.Close(writer)
	case err == nil || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled):
		common.Close(writer)
	case errors.Is(err, io.ErrClosedPipe):
		pool.mu.Lock()
		closed := pool.closed
		pool.mu.Unlock()
		if closed {
			session.SubmitOutboundErrorToOriginator(ctx, owntraffic.Stale)
		}
		common.Interrupt(writer)
	default:
		session.SubmitOutboundErrorToOriginator(ctx, muxCarrierFailure(err))
		common.Interrupt(writer)
	}
}

func (h *managedMuxHandler) Close() error {
	h.tcp.close()
	h.udp.close()
	if h.plain != nil {
		_ = h.plain.Close()
	}
	return h.Handler.Close()
}

type managedMuxPool struct {
	mu     sync.Mutex
	closed bool
	lanes  []*managedMuxLane
}

// Each lane has its own native pool so a DNS lookup can avoid only the carrier
// that needs its answer. The lane admits streams below the native pool's limits.
type managedMuxLane struct {
	*xrayOutbound.Handler
	proxy       proxy.Outbound
	dependency  muxDialDependency
	carrierDone atomic.Pointer[<-chan struct{}]
	active      int32
	uses        int
	idleSince   time.Time
}

func (l *managedMuxLane) warm() bool {
	done := l.carrierDone.Load()
	if done == nil {
		return false
	}
	select {
	case <-*done:
		return false
	default:
		return true
	}
}

func (l *managedMuxLane) Dial(ctx context.Context, dest xrayNet.Destination) (stat.Connection, error) {
	l.carrierDone.Store(nil)
	ctx = xraydialer.WithRecursionGuard(ctx, xrayDialAttribution{dependency: &l.dependency})
	ctx, finish := xraydialer.TrackFlow(ctx)
	// XHTTP can use the flow ID to open sockets after Dial has returned.
	stop := context.AfterFunc(ctx, finish)
	conn, err := l.Handler.Dial(ctx, dest)
	if err == nil {
		done := ctx.Done()
		l.carrierDone.Store(&done)
		return conn, nil
	}
	if stop() {
		finish()
	}
	// Xray's retry error renders attempts without unwrapping them.
	var reason owntraffic.Failure
	if errors.As(err, &reason) {
		return conn, fmt.Errorf("%s%w]", muxDialFailurePrefix, reason)
	}
	return conn, err
}

const muxDialFailurePrefix = "[managed mux carrier: "

func muxCarrierFailure(err error) error {
	var reason owntraffic.Failure
	if errors.As(err, &reason) {
		return err
	}
	if xraydialer.IsIdentityError(err) {
		return owntraffic.Identity
	}
	if errors.Is(err, retry.ErrRetryFailed) {
		for _, attempt := range strings.Split(err.Error(), muxDialFailurePrefix)[1:] {
			value, _, ok := strings.Cut(attempt, "]")
			resolved := owntraffic.Failure(value)
			if ok && owntraffic.Reason(resolved) == resolved {
				if resolved == owntraffic.Identity {
					return resolved
				}
				if reason == "" || resolved == owntraffic.Stale {
					reason = resolved
				}
			}
		}
		if reason != "" {
			return reason
		}
	}
	return owntraffic.Unavailable
}

type managedMuxLaneConfig struct {
	lane *managedMuxLane
	udp  bool
}

func init() {
	common.Must(common.RegisterConfig((*managedMuxLaneConfig)(nil), func(ctx context.Context, raw any) (any, error) {
		cfg := raw.(*managedMuxLaneConfig)
		settings, err := cfg.lane.ProxySettings().GetInstance()
		if err != nil {
			return nil, err
		}
		mux := &vless.Multiplex{Concurrency: 65535, XudpProxyUDP443: "allow"}
		if cfg.udp {
			mux.XudpConcurrency, mux.Concurrency = mux.Concurrency, 0
		}
		settings = withXrayMux(settings, mux)
		if settings == nil {
			return nil, errors.New("xray outbound does not support multiplex")
		}
		return common.CreateObject(session.ContextWithFullHandler(ctx, cfg.lane), settings)
	}))
}

func withXrayMux(settings any, mux *vless.Multiplex) proto.Message {
	switch settings := settings.(type) {
	case *vlessOutbound.Config:
		settings.Multiplex = mux
		return settings
	case *vmessOutbound.Config:
		settings.Multiplex = mux
		return settings
	default:
		return nil
	}
}

const managedMuxMaxUses = 128

func (p *managedMuxPool) acquire(h *managedMuxHandler, attribution xrayDialAttribution, limit int32, udp bool) (*managedMuxLane, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, owntraffic.Stale
	}
	p.lanes = slices.DeleteFunc(p.lanes, func(l *managedMuxLane) bool {
		if l.active != 0 || l.warm() && l.uses < managedMuxMaxUses && time.Since(l.idleSince) < 16*time.Second {
			return false
		}
		common.Close(l.proxy)
		return true
	})
	for _, l := range p.lanes {
		if l.warm() && l.active < limit && l.uses < managedMuxMaxUses && l.dependency.tryTrackLookup(attribution) {
			l.active++
			l.uses++
			return l, nil
		}
	}
	l := &managedMuxLane{Handler: h.Handler, active: 1, uses: 1}
	obj, err := xrayCore.CreateObject(h.instance, &managedMuxLaneConfig{lane: l, udp: udp})
	if err != nil {
		return nil, err
	}
	l.proxy = obj.(proxy.Outbound)
	l.dependency.tryTrackLookup(attribution)
	p.lanes = append(p.lanes, l)
	return l, nil
}

func (p *managedMuxPool) release(l *managedMuxLane, attribution xrayDialAttribution) {
	p.mu.Lock()
	defer p.mu.Unlock()
	l.dependency.untrackLookup(attribution)
	l.active--
	if l.active == 0 {
		l.idleSince = time.Now()
	}
}

func (p *managedMuxPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, l := range p.lanes {
		common.Close(l.proxy)
	}
	p.lanes = nil
}
