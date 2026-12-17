//go:build !no_mihomo

package core

import (
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
)

// mihomoTraffic is what the session's servers carried. mihomo's own totals are
// no use for it: they count every connection, DIRECT ones too, and last the
// whole process. The outbounds of each session count for it instead
// (followOutbounds), so the numbers of two that live at once never mix.
type mihomoTraffic struct {
	exit mihomoCount
	// others are the servers a route names. Their bytes are no proof that the
	// exit the liveness probe goes through is alive.
	others mihomoCount
}

type mihomoCount struct{ up, down atomic.Int64 }

func (t *mihomoTraffic) proxied() (rx, tx uint64) {
	return uint64(t.exit.down.Load() + t.others.down.Load()), uint64(t.exit.up.Load() + t.others.up.Load())
}

func (t *mihomoTraffic) byExit() (rx, tx uint64) {
	return uint64(t.exit.down.Load()), uint64(t.exit.up.Load())
}

type mihomoLeaf int

const (
	mihomoLeafDirect mihomoLeaf = iota
	mihomoLeafLocal
	mihomoLeafGroup
	mihomoLeafServer
)

func mihomoLeafClass(tp C.AdapterType) mihomoLeaf {
	switch tp {
	case C.Direct:
		return mihomoLeafDirect
	case C.Reject, C.RejectDrop, C.Pass, C.Compatible, C.Dns:
		return mihomoLeafLocal
	case C.Relay, C.Selector, C.Fallback, C.URLTest, C.LoadBalance:
		return mihomoLeafGroup
	default:
		return mihomoLeafServer
	}
}

// followOutbounds has every leaf outbound of cfg count and keep the flows it
// carries for the session. The adapter is swapped inside the parsed proxy
// rather than the proxy replaced, so every group and the GLOBAL selector, built
// from that same proxy, reach the followed one too. A group is left as it is:
// its flows are its members'.
func (r *mihomoRun) followOutbounds(cfg *mihomoCfg.Config) {
	for name, proxy := range cfg.Proxies {
		outbound, ok := proxy.(*adapter.Proxy)
		if !ok {
			continue
		}
		leaf := mihomoLeafClass(outbound.Type())
		followed := &followedOutbound{ProxyAdapter: outbound.ProxyAdapter, flows: &r.flows, kind: mihomoFlowKind{leaf, r.configs}}
		switch {
		case leaf == mihomoLeafGroup:
			continue
		case slices.Contains(r.exit, name):
			followed.count = &r.carried.exit
		case leaf == mihomoLeafServer:
			followed.count = &r.carried.others
		}
		outbound.ProxyAdapter = followed
	}
}

// followedOutbound is a leaf outbound whose flows are its session's.
type followedOutbound struct {
	C.ProxyAdapter
	flows *mihomoFlows
	kind  mihomoFlowKind
	count *mihomoCount // nil for an outbound that reaches no server
}

// ofNoUser is true of a dial mihomo or the core makes for itself: its DNS
// client's, a probe's, a group's health check, which names no source.
func ofNoUser(metadata *C.Metadata) bool {
	return metadata.Type == C.INNER || !metadata.SrcIP.IsValid()
}

func (o *followedOutbound) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	conn, err := o.ProxyAdapter.DialContext(ctx, metadata)
	if err != nil || ofNoUser(metadata) {
		return conn, err
	}
	flow := &countedConn{Conn: conn, flows: o.flows, count: o.count}
	if !o.flows.add(flow, o.kind) {
		_ = conn.Close()
		return nil, errSessionEnded
	}
	return flow, nil
}

func (o *followedOutbound) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	conn, err := o.ProxyAdapter.ListenPacketContext(ctx, metadata)
	if err != nil || ofNoUser(metadata) {
		return conn, err
	}
	flow := &countedPacketConn{PacketConn: conn, flows: o.flows, count: o.count}
	if !o.flows.add(flow, o.kind) {
		_ = conn.Close()
		return nil, errSessionEnded
	}
	return flow, nil
}

// mihomoFlows are the flows a session's outbounds carry, from their dial to
// their close.
type mihomoFlows struct {
	mu   sync.Mutex
	open map[io.Closer]mihomoFlowKind
	// servedSince is the first config whose outbounds may still reach a
	// server; ended refuses every flow. A dial under way as either moves is
	// closed when it comes back.
	servedSince int
	ended       bool
}

// mihomoFlowKind is what carries a flow: an outbound of the session's config
// of that number.
type mihomoFlowKind struct {
	leaf   mihomoLeaf
	config int
}

func (f *mihomoFlows) add(flow io.Closer, kind mihomoFlowKind) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refusesLocked(kind) {
		return false
	}
	if f.open == nil {
		f.open = map[io.Closer]mihomoFlowKind{}
	}
	f.open[flow] = kind
	return true
}

func (f *mihomoFlows) refusesLocked(kind mihomoFlowKind) bool {
	return f.ended || kind.leaf == mihomoLeafServer && kind.config < f.servedSince
}

func (f *mihomoFlows) forget(flow io.Closer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.open, flow)
}

// endServersBefore ends the flows that outbounds of an earlier config carry to
// a server.
func (f *mihomoFlows) endServersBefore(config int) {
	f.close(func() { f.servedSince = config })
}

func (f *mihomoFlows) end() {
	f.close(func() { f.ended = true })
}

// close ends the open flows that are refused once narrow has run.
func (f *mihomoFlows) close(narrow func()) {
	f.mu.Lock()
	narrow()
	var refused []io.Closer
	for flow, kind := range f.open {
		if f.refusesLocked(kind) {
			refused = append(refused, flow)
		}
	}
	f.mu.Unlock()
	for _, flow := range refused {
		_ = flow.Close()
	}
}

func (c *mihomoCount) sent(n int64) {
	if c != nil {
		c.up.Add(n)
	}
}

func (c *mihomoCount) received(n int64) {
	if c != nil {
		c.down.Add(n)
	}
}

// countedConn counts on every path the relay takes: plain and buffer reads
// and writes, and the count functions it collects when it unwraps a
// connection for a direct copy. It is not replaceable, or the relay would
// unwrap past it and the bytes would go uncounted.
type countedConn struct {
	C.Conn
	flows *mihomoFlows
	count *mihomoCount
}

func (c *countedConn) Close() error {
	c.flows.forget(c)
	return c.Conn.Close()
}

func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.count.received(int64(n))
	return n, err
}

func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.count.sent(int64(n))
	return n, err
}

func (c *countedConn) ReadBuffer(buffer *buf.Buffer) error {
	err := c.Conn.ReadBuffer(buffer)
	c.count.received(int64(buffer.Len()))
	return err
}

func (c *countedConn) WriteBuffer(buffer *buf.Buffer) error {
	n := buffer.Len()
	err := c.Conn.WriteBuffer(buffer)
	c.count.sent(int64(n))
	return err
}

func (c *countedConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	return c.Conn, []N.CountFunc{func(n int64) { c.count.received(n) }}
}

func (c *countedConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	return c.Conn, []N.CountFunc{func(n int64) { c.count.sent(n) }}
}

func (c *countedConn) ReaderReplaceable() bool { return false }

func (c *countedConn) WriterReplaceable() bool { return false }

func (c *countedConn) Upstream() any { return c.Conn }

type countedPacketConn struct {
	C.PacketConn
	flows *mihomoFlows
	count *mihomoCount
}

func (c *countedPacketConn) Close() error {
	c.flows.forget(c)
	return c.PacketConn.Close()
}

func (c *countedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	c.count.received(int64(n))
	return n, addr, err
}

func (c *countedPacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	data, put, addr, err := c.PacketConn.WaitReadFrom()
	c.count.received(int64(len(data)))
	return data, put, addr, err
}

func (c *countedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(b, addr)
	c.count.sent(int64(n))
	return n, err
}

func (c *countedPacketConn) Upstream() any { return c.PacketConn }
