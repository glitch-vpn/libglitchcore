//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync/atomic"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/loopback"
	"github.com/metacubex/mihomo/component/resolver"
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
	closed atomic.Bool
}

// Close also ends the dials: a client of mihomo's dialled once it is closed
// opens another connection to the server, which nothing closes.
func (o *followedOutbound) Close() error {
	o.closed.Store(true)
	return o.ProxyAdapter.Close()
}

// ended is true of an outbound that dials no more. A direct one goes on through
// a reset.
func (o *followedOutbound) ended() bool {
	return o.run.life.Err() != nil || o.leaf == mihomoLeafServer && o.closed.Load()
}

// ofNoUser is true of a dial mihomo or the core makes for itself: its DNS
// client's, a probe's, a group's health check, which names no source.
func ofNoUser(metadata *C.Metadata) bool {
	return metadata.Type == C.INNER || !metadata.SrcIP.IsValid()
}

func (r *mihomoRun) dialContext(ctx context.Context) (context.Context, func()) {
	dial, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.life, cancel)
	return dial, func() {
		stop()
		cancel()
	}
}

func (o *followedOutbound) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	conn, err := o.dial(ctx, metadata)
	// mihomo retries a failed dial for up to five seconds, and the stop waits
	// for the flow that long.
	if err != nil && o.run.life.Err() != nil && !ofNoUser(metadata) {
		return outbound.NewReject().DialContext(ctx, metadata)
	}
	return conn, err
}

func (o *followedOutbound) dial(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if o.ended() {
		return nil, errSessionEnded
	}
	dial, done := o.run.dialContext(ctx)
	defer done()
	conn, err := o.dialLeaf(dial, metadata)
	if err != nil {
		return nil, err
	}
	if ofNoUser(metadata) {
		o.reportOwn(metadata, conn.Chains())
		return conn, nil
	}
	flow := &mihomoTCPFlow{Conn: conn, outbound: o, route: routeOf(metadata)}
	if !o.run.flows.add(flow) {
		_ = conn.Close()
		return nil, errSessionEnded
	}
	return flow, nil
}

// dialLeaf is the outbound's own dial. In a proxy session a direct one is made
// here as mihomo makes it, since mihomo's takes no control on its socket.
func (o *followedOutbound) dialLeaf(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	direct, ok := o.ProxyAdapter.(*outbound.Direct)
	if !ok || ownListenerPort.Load() == 0 {
		return o.ProxyAdapter.DialContext(ctx, metadata)
	}
	conn, err := dialer.DialContext(ctx, "tcp", metadata.RemoteAddress(), append(direct.DialOptions(),
		dialer.WithResolver(resolver.DirectHostResolver),
		dialer.WithNetDialer(&net.Dialer{Control: refuseOwnListener}))...)
	if errors.Is(err, errOwnProxyListener) {
		// mihomo does not try this one again.
		return nil, fmt.Errorf("%w: %w", loopback.ErrReject, err)
	}
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, direct), nil
}

func (o *followedOutbound) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if source, tun := metadata.RawSrcAddr.(mihomoUDPSource); tun {
		if source.owner != &o.run.udp || !o.run.udp.start() {
			return outbound.NewReject().ListenPacketContext(ctx, metadata)
		}
		defer o.run.udp.active.Done()
		conn, err := o.listenPacket(ctx, metadata)
		// A failed dial is retried by mihomo even after cancellation.
		if err != nil && o.run.life.Err() != nil {
			return outbound.NewReject().ListenPacketContext(ctx, metadata)
		}
		return conn, err
	}
	return o.listenPacket(ctx, metadata)
}

func (o *followedOutbound) listenPacket(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if o.ended() {
		return nil, errSessionEnded
	}
	dial, done := o.run.dialContext(ctx)
	defer done()
	conn, err := o.ProxyAdapter.ListenPacketContext(dial, metadata)
	if err != nil {
		return nil, err
	}
	if ofNoUser(metadata) {
		o.reportOwn(metadata, conn.Chains())
		return conn, nil
	}
	_, fromTunnel := metadata.RawSrcAddr.(mihomoUDPSource)
	flow := &mihomoUDPFlow{PacketConn: conn, outbound: o, fromTunnel: fromTunnel, route: routeOf(metadata)}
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
	route    *mihomoRoute // nil unless the inspector recorded as a rule took it
}

func (c *mihomoTCPFlow) carrier() *followedOutbound { return c.outbound }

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
	outbound   *followedOutbound
	fromTunnel bool
	route      *mihomoRoute // as mihomoTCPFlow's
}

func (c *mihomoUDPFlow) carrier() *followedOutbound { return c.outbound }

func (c *mihomoUDPFlow) Close() error {
	c.outbound.run.flows.forget(c)
	return c.PacketConn.Close()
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
	if c.fromTunnel {
		if !c.outbound.run.udp.start() {
			return 0, errSessionEnded
		}
		defer c.outbound.run.udp.active.Done()
	}
	// The socket carries datagrams to any address, so each one is asked about.
	if to, ok := addr.(*net.UDPAddr); ok && c.outbound.leaf == mihomoLeafDirect && isOwnListener(to.AddrPort()) {
		return 0, errOwnProxyListener
	}
	n, err := c.PacketConn.WriteTo(b, addr)
	c.outbound.count.sent(int64(n))
	return n, err
}

func (c *mihomoUDPFlow) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if !c.fromTunnel {
		return c.PacketConn.ResolveUDP(ctx, metadata)
	}
	run := c.outbound.run
	if !run.udp.start() {
		return errSessionEnded
	}
	defer run.udp.active.Done()
	dial, done := run.dialContext(ctx)
	defer done()
	return c.PacketConn.ResolveUDP(dial, metadata)
}

func (c *mihomoUDPFlow) Upstream() any { return c.PacketConn }
