//go:build !no_xray

package core

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

// xrayUserTraffic counts the payload of the user's own flows at xray's
// dispatcher, where a flow enters the instance and where the core's probes and
// the exit echo, which enter as ExitEchoTag, and its lookups for the rules by
// address, which enter as NameLookupTag, are told apart by who started them.
// Both directions count only for a flow the main exit carries: tx is what such
// a flow sent, rx what the exit sent back to it. A flow routed direct, or
// to a block rule, or to another named server, or to xray's own DNS, is neither
// proof that the exit carries nor a send the exit is asked to answer. The
// outbound counters xray keeps are one layer further out: they take in the
// proxy protocol's own replies and mux's end frames, which a probe against a
// server that answers but reaches nothing moves.
type xrayUserTraffic struct {
	exit       map[string]bool
	inst       atomic.Pointer[xrayCore.Instance]
	rx, tx     atomic.Uint64
	dispatchMu sync.Mutex
	dispatches sync.WaitGroup
	closing    bool
}

func (t *xrayUserTraffic) beginDispatch() bool {
	t.dispatchMu.Lock()
	defer t.dispatchMu.Unlock()
	if t.closing {
		return false
	}
	t.dispatches.Add(1)
	return true
}

func (t *xrayUserTraffic) stopDispatching() {
	t.dispatchMu.Lock()
	t.closing = true
	t.dispatchMu.Unlock()
}

func newXrayUserTraffic(exitTags []string) *xrayUserTraffic {
	if len(exitTags) == 0 {
		exitTags = []string{xrayconfig.OutboundTag}
	}
	t := &xrayUserTraffic{exit: make(map[string]bool, len(exitTags))}
	for _, tag := range exitTags {
		t.exit[tag] = true
	}
	return t
}

func (t *xrayUserTraffic) read() (rx, tx uint64) { return t.rx.Load(), t.tx.Load() }

// xrayUserFlow is one flow of the user's. The route is chosen after the flow's
// first bytes may have moved (sniffing waits for them, and a client does not
// wait for the route), so what the flow sends before the route reaches the exit
// is held in unrouted and counted once it does. A flow that never reaches the
// exit never counts.
type xrayUserFlow struct {
	traffic  *xrayUserTraffic
	toExit   atomic.Bool
	unrouted atomic.Uint64
}

func (f *xrayUserFlow) sent(n int) {
	if f.toExit.Load() {
		f.traffic.tx.Add(uint64(n))
		return
	}
	f.unrouted.Add(uint64(n))
	// The route may have reached the exit between the check and the add.
	if f.toExit.Load() {
		f.countUnrouted()
	}
}

func (f *xrayUserFlow) received(n int) {
	if f.toExit.Load() {
		f.traffic.rx.Add(uint64(n))
	}
}

func (f *xrayUserFlow) reachedExit() {
	f.toExit.Store(true)
	f.countUnrouted()
}

func (f *xrayUserFlow) countUnrouted() {
	if n := f.unrouted.Swap(0); n > 0 {
		f.traffic.tx.Add(n)
	}
}

// xrayUserTrafficKey carries the session's counter in the instance's context to
// the dispatcher's constructor.
type xrayUserTrafficKey struct{}

// xrayUserFlowKey carries a flow's counter in the context xray hands to the
// outbound that carries it.
type xrayUserFlowKey struct{}

// xrayUserTrafficApp is the marker app the session's config holds in place of
// xray's dispatcher; any message type no other app of xray uses would do.
func xrayUserTrafficApp(name string) *serial.TypedMessage {
	return serial.ToTypedMessage(wrapperspb.String(name))
}

func init() {
	common.Must(common.RegisterConfig((*wrapperspb.StringValue)(nil), func(ctx context.Context, _ interface{}) (interface{}, error) {
		inner, err := common.CreateObject(ctx, &dispatcher.Config{})
		if err != nil {
			return nil, err
		}
		counted, ok := ctx.Value(xrayUserTrafficKey{}).(*xrayUserTraffic)
		if !ok {
			return inner, nil
		}
		defaultDispatcher, ok := inner.(*dispatcher.DefaultDispatcher)
		if !ok {
			return nil, errors.New("xray's dispatcher is not the default one")
		}
		nameModule, err := ownNameLookups(ctx)
		if err != nil {
			return nil, err
		}
		// The dispatcher takes its features from the instance once all are there.
		// This asks for the same ones, so it runs right after that does, and gives
		// the dispatcher an outbound manager whose handlers of the main exit tell a
		// flow when its route reaches them, and a router whose rules by address
		// meet the names no rule by name took.
		counting := &xrayCountingDispatcher{Dispatcher: defaultDispatcher, traffic: counted}
		err = xrayCore.RequireFeatures(ctx, func(handlers outbound.Manager, router routing.Router, policies policy.Manager, statistics stats.Manager, sessionDNS dns.Client) error {
			router, counting.names, counting.nameQueries = meetNames(ctx, router, nameModule, sessionDNS)
			return defaultDispatcher.Init(&dispatcher.Config{}, &xrayExitManager{Manager: handlers, exit: counted.exit, traffic: counted}, router, policies, statistics)
		})
		if err != nil {
			return nil, err
		}
		return counting, nil
	}))
}

// countUserTraffic swaps xray's dispatcher app in cfg for the counting one. It
// reports false when cfg holds no dispatcher app, which a config built by the
// core always does.
func countUserTraffic(cfg *xrayCore.Config) bool {
	for i, app := range cfg.App {
		if app.Type == serial.GetMessageType(&dispatcher.Config{}) {
			cfg.App[i] = xrayUserTrafficApp("glitch-user-traffic")
			return true
		}
	}
	return false
}

// xrayExitManager wraps every dispatched outbound handler to track managed
// flows and report when a flow reaches a main-exit outbound.
type xrayExitManager struct {
	outbound.Manager
	exit    map[string]bool
	traffic *xrayUserTraffic
}

func (m *xrayExitManager) GetHandler(tag string) outbound.Handler {
	return m.announcing(m.Manager.GetHandler(tag))
}

func (m *xrayExitManager) GetDefaultHandler() outbound.Handler {
	return m.announcing(m.Manager.GetDefaultHandler())
}

func (m *xrayExitManager) announcing(handler outbound.Handler) outbound.Handler {
	if handler == nil {
		return nil
	}
	return xrayExitHandler{Handler: handler, isExit: m.exit[handler.Tag()], traffic: m.traffic}
}

// xrayExitHandler tracks managed flow cleanup and reports main-exit flows.
type xrayExitHandler struct {
	outbound.Handler
	isExit  bool
	traffic *xrayUserTraffic
}

func (h xrayExitHandler) Dispatch(ctx context.Context, link *transport.Link) {
	if h.traffic != nil {
		if !h.traffic.beginDispatch() {
			common.Interrupt(link.Writer)
			common.Interrupt(link.Reader)
			return
		}
		defer h.traffic.dispatches.Done()
	}
	if h.isExit {
		if flow, ok := ctx.Value(xrayUserFlowKey{}).(*xrayUserFlow); ok {
			flow.reachedExit()
		}
	}
	ctx, finish := xraydialer.TrackFlow(ctx)
	defer finish()
	if h.traffic != nil {
		xraydialer.NotifyOutboundDial(ctx, h.traffic.inst.Load(), h.Handler.Tag())
	}
	h.Handler.Dispatch(ctx, link)
}

// xrayCountingDispatcher is xray's dispatcher, counting the flows that do not
// come from the core itself.
type xrayCountingDispatcher struct {
	routing.Dispatcher
	traffic *xrayUserTraffic
	// names are the session's lookups for the rules by address, nil where it
	// makes none. Their queries enter under nameQueries.
	names       *nameAddresses
	nameQueries string
}

// flow is the counter of the flow entering with ctx and the context to dispatch
// it in, or nil for a flow that is the core's own.
func (d *xrayCountingDispatcher) flow(ctx context.Context) (context.Context, *xrayUserFlow) {
	if tag := inboundTag(ctx); tag == xrayconfig.ExitEchoTag || tag == xrayconfig.NameLookupTag {
		return ctx, nil
	}
	flow := &xrayUserFlow{traffic: d.traffic}
	ctx = xrayconfig.WithNameAddresses(ctx, d.names.of)
	return context.WithValue(ctx, xrayUserFlowKey{}, flow), flow
}

func inboundTag(ctx context.Context) string {
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		return inbound.Tag
	}
	return ""
}

func (d *xrayCountingDispatcher) Dispatch(ctx context.Context, destination xrayNet.Destination) (*transport.Link, error) {
	tag := inboundTag(ctx)
	ctx, flow := d.flow(ctx)
	link, err := d.Dispatcher.Dispatch(ctx, destination)
	if err == nil && d.names != nil && tag == d.nameQueries {
		link = d.resolverLink(link, tag == xrayconfig.NameLookupTag && destination.Network == xrayNet.Network_TCP)
	}
	if err != nil || flow == nil {
		return link, err
	}
	return &transport.Link{
		Reader: &countingReader{Reader: link.Reader, count: flow.received},
		Writer: &countingWriter{Writer: link.Writer, count: flow.sent},
	}, nil
}

// resolverLink notes whatever a resolver sends back. xray leaves a connection
// that brings no answer open for minutes; with closeSilent it ends with the
// lookup's time.
func (d *xrayCountingDispatcher) resolverLink(link *transport.Link, closeSilent bool) *transport.Link {
	var unanswered *time.Timer
	if closeSilent {
		unanswered = time.AfterFunc(nameLookupLimit, func() {
			common.Interrupt(link.Writer)
			common.Interrupt(link.Reader)
		})
	}
	return &transport.Link{Writer: link.Writer, Reader: &countingReader{Reader: link.Reader, count: func(int) {
		if unanswered != nil {
			unanswered.Stop()
		}
		d.names.resolverSpoke()
	}}}
}

func (d *xrayCountingDispatcher) DispatchLink(ctx context.Context, destination xrayNet.Destination, link *transport.Link) error {
	ctx, flow := d.flow(ctx)
	if flow != nil {
		link = &transport.Link{
			Reader: &countingReader{Reader: link.Reader, count: flow.sent},
			Writer: &countingWriter{Writer: link.Writer, count: flow.received},
		}
	}
	return d.Dispatcher.DispatchLink(ctx, destination, link)
}

// countingReader passes the size of what it reads to count.
type countingReader struct {
	buf.Reader
	count func(n int)
}

func (r *countingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if n := mb.Len(); n > 0 {
		r.count(int(n))
	}
	return mb, err
}

func (r *countingReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	timed, ok := r.Reader.(buf.TimeoutReader)
	if !ok {
		return r.ReadMultiBuffer()
	}
	mb, err := timed.ReadMultiBufferTimeout(timeout)
	if n := mb.Len(); n > 0 {
		r.count(int(n))
	}
	return mb, err
}

func (r *countingReader) Interrupt() { common.Interrupt(r.Reader) }

// countingWriter passes the size of what it writes to count.
type countingWriter struct {
	buf.Writer
	count func(n int)
}

func (w *countingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	n := mb.Len()
	err := w.Writer.WriteMultiBuffer(mb)
	if n > 0 {
		w.count(int(n))
	}
	return err
}

func (w *countingWriter) Close() error { return common.Close(w.Writer) }
func (w *countingWriter) Interrupt()   { common.Interrupt(w.Writer) }
