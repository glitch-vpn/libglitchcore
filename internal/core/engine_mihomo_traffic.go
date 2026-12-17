//go:build !no_mihomo

package core

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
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
		followed := &followedOutbound{ProxyAdapter: outbound.ProxyAdapter, run: r, leaf: leaf, config: r.parsed}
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
	run    *mihomoRun
	leaf   mihomoLeaf
	config int          // the session's config the outbound is of
	count  *mihomoCount // nil for an outbound that reaches no server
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
	flow := &mihomoTCPFlow{Conn: conn, outbound: o}
	if !o.run.flows.add(flow) {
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
	flow := &mihomoUDPFlow{PacketConn: conn, outbound: o, app: netip.AddrPortFrom(metadata.SrcIP.Unmap(), metadata.SrcPort),
		host: metadata.Host, first: netip.AddrPortFrom(metadata.DstIP.Unmap(), metadata.DstPort)}
	o.run.sockets.Store(flow.app, flow)
	if !o.run.flows.add(flow) {
		_ = flow.Close()
		return nil, errSessionEnded
	}
	return flow, nil
}

// toServerBefore picks the flows that outbounds of an earlier config than that
// carry to a server.
func toServerBefore(config int) func(sessionFlow) bool {
	return func(flow sessionFlow) bool {
		o := flow.(interface{ carrier() *followedOutbound }).carrier()
		return o.leaf == mihomoLeafServer && o.config < config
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

// mihomoTCPFlow counts on every path the relay takes: plain and buffer reads
// and writes, and the count functions it collects when it unwraps a
// connection for a direct copy. It is not replaceable, or the relay would
// unwrap past it and the bytes would go uncounted.
type mihomoTCPFlow struct {
	C.Conn
	outbound *followedOutbound
}

func (c *mihomoTCPFlow) carrier() *followedOutbound { return c.outbound }

func (c *mihomoTCPFlow) direct() bool { return c.outbound.leaf == mihomoLeafDirect }

func (c *mihomoTCPFlow) Close() error {
	c.outbound.run.flows.forget(c)
	return c.Conn.Close()
}

func (c *mihomoTCPFlow) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.outbound.count.received(int64(n))
	return n, err
}

func (c *mihomoTCPFlow) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.outbound.count.sent(int64(n))
	return n, err
}

func (c *mihomoTCPFlow) ReadBuffer(buffer *buf.Buffer) error {
	err := c.Conn.ReadBuffer(buffer)
	c.outbound.count.received(int64(buffer.Len()))
	return err
}

func (c *mihomoTCPFlow) WriteBuffer(buffer *buf.Buffer) error {
	n := buffer.Len()
	err := c.Conn.WriteBuffer(buffer)
	c.outbound.count.sent(int64(n))
	return err
}

func (c *mihomoTCPFlow) UnwrapReader() (io.Reader, []N.CountFunc) {
	return c.Conn, []N.CountFunc{func(n int64) { c.outbound.count.received(n) }}
}

func (c *mihomoTCPFlow) UnwrapWriter() (io.Writer, []N.CountFunc) {
	return c.Conn, []N.CountFunc{func(n int64) { c.outbound.count.sent(n) }}
}

func (c *mihomoTCPFlow) ReaderReplaceable() bool { return false }

func (c *mihomoTCPFlow) WriterReplaceable() bool { return false }

func (c *mihomoTCPFlow) Upstream() any { return c.Conn }

// mihomoUDPFlow is every datagram of one app's socket: mihomo keeps them on the
// outbound its first one took.
type mihomoUDPFlow struct {
	C.PacketConn
	outbound *followedOutbound
	app      netip.AddrPort
	// Where the first datagram went, by name or by address.
	host  string
	first netip.AddrPort
}

func (c *mihomoUDPFlow) carrier() *followedOutbound { return c.outbound }

func (c *mihomoUDPFlow) direct() bool { return c.outbound.leaf == mihomoLeafDirect }

func (c *mihomoUDPFlow) Close() error {
	c.outbound.run.sockets.CompareAndDelete(c.app, c)
	c.outbound.run.flows.forget(c)
	return c.PacketConn.Close()
}

// goesTo reports whether destination is the one the flow was opened for.
func (c *mihomoUDPFlow) goesTo(destination netip.AddrPort) bool {
	if destination.Port() != c.first.Port() {
		return false
	}
	if name, ok := fakeAddressName(destination.Addr()); ok {
		return name == c.host
	}
	return destination.Addr().Unmap() == c.first.Addr()
}

func (c *mihomoUDPFlow) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	c.outbound.count.received(int64(n))
	return n, addr, err
}

func (c *mihomoUDPFlow) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	data, put, addr, err := c.PacketConn.WaitReadFrom()
	c.outbound.count.received(int64(len(data)))
	return data, put, addr, err
}

func (c *mihomoUDPFlow) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(b, addr)
	c.outbound.count.sent(int64(n))
	return n, err
}

func (c *mihomoUDPFlow) Upstream() any { return c.PacketConn }
