//go:build !no_xray

package core

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

// xrayUserTraffic counts the payload of the user's own flows at xray's
// dispatcher, where a flow enters the instance and where the core's probes and
// the exit echo, which enter as ExitEchoTag, are told apart by who started
// them. rx is what the main exit's outbounds sent back to a flow, so a flow
// routed direct, or to another named server, or to xray's own DNS, is not proof
// that the main exit carries; tx is what the flows sent. The outbound counters
// xray keeps are one layer further out: they take in the proxy protocol's own
// replies and mux's end frames, which a probe against a server that answers but
// reaches nothing moves.
type xrayUserTraffic struct {
	exit   map[string]bool
	rx, tx atomic.Uint64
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

// xrayUserTrafficKey carries the session's counter in the instance's context to
// the dispatcher's constructor.
type xrayUserTrafficKey struct{}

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
		return &xrayCountingDispatcher{Dispatcher: inner.(routing.Dispatcher), traffic: counted}, nil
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

// xrayCountingDispatcher is xray's dispatcher, counting the flows that do not
// come from the core itself.
type xrayCountingDispatcher struct {
	routing.Dispatcher
	traffic *xrayUserTraffic
}

// flow is the outbound xray will record the flow's route in, and whether the
// flow is the user's.
func (d *xrayCountingDispatcher) flow(ctx context.Context) (context.Context, *session.Outbound, bool) {
	if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Tag == xrayconfig.ExitEchoTag {
		return ctx, nil, false
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	return ctx, outbounds[len(outbounds)-1], true
}

func (d *xrayCountingDispatcher) Dispatch(ctx context.Context, destination xrayNet.Destination) (*transport.Link, error) {
	ctx, outbound, counted := d.flow(ctx)
	link, err := d.Dispatcher.Dispatch(ctx, destination)
	if err != nil || !counted {
		return link, err
	}
	return &transport.Link{
		Reader: &countingReader{Reader: link.Reader, outbound: outbound, exit: d.traffic.exit, into: &d.traffic.rx},
		Writer: &countingWriter{Writer: link.Writer, into: &d.traffic.tx},
	}, nil
}

func (d *xrayCountingDispatcher) DispatchLink(ctx context.Context, destination xrayNet.Destination, link *transport.Link) error {
	ctx, outbound, counted := d.flow(ctx)
	if counted {
		link = &transport.Link{
			Reader: &countingReader{Reader: link.Reader, into: &d.traffic.tx},
			Writer: &countingWriter{Writer: link.Writer, outbound: outbound, exit: d.traffic.exit, into: &d.traffic.rx},
		}
	}
	return d.Dispatcher.DispatchLink(ctx, destination, link)
}

// countingReader adds the bytes it reads to into; with outbound set, only when
// the flow's route has reached one of exit. The route is recorded before a byte
// moves in either direction, so a flow's first read already finds it.
type countingReader struct {
	buf.Reader
	outbound *session.Outbound
	exit     map[string]bool
	into     *atomic.Uint64
}

func (r *countingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	r.count(mb)
	return mb, err
}

func (r *countingReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	timed, ok := r.Reader.(buf.TimeoutReader)
	if !ok {
		return r.ReadMultiBuffer()
	}
	mb, err := timed.ReadMultiBufferTimeout(timeout)
	r.count(mb)
	return mb, err
}

func (r *countingReader) count(mb buf.MultiBuffer) {
	if n := mb.Len(); n > 0 && (r.outbound == nil || r.exit[r.outbound.Tag]) {
		r.into.Add(uint64(n))
	}
}

func (r *countingReader) Interrupt() { common.Interrupt(r.Reader) }

type countingWriter struct {
	buf.Writer
	outbound *session.Outbound
	exit     map[string]bool
	into     *atomic.Uint64
}

func (w *countingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	n := mb.Len()
	err := w.Writer.WriteMultiBuffer(mb)
	if n > 0 && (w.outbound == nil || w.exit[w.outbound.Tag]) {
		w.into.Add(uint64(n))
	}
	return err
}

func (w *countingWriter) Close() error { return common.Close(w.Writer) }
func (w *countingWriter) Interrupt()   { common.Interrupt(w.Writer) }
