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
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// mihomo's totals count every connection, DIRECT ones too, and last the whole
// process; xray counts its proxy outbounds for one session. DIRECT is wrapped
// to count its own bytes, so mihomo too reports what the tunnel proxied since
// the session started. For the liveness loop, which asks what the main exit
// carried, every other leaf outbound is wrapped as well, REJECT and the servers
// a route names among them.
type mihomoTraffic struct {
	directUp, directDown   atomic.Int64
	offExitUp, offExitDown atomic.Int64

	// mu holds a session's start against a read: a read that straddled a
	// start would raise the new session's mark to the old session's total.
	mu                 sync.Mutex
	baseUp, baseDown   int64
	shownUp, shownDown uint64
	exitUp, exitDown   uint64
}

var mihomoSessionTraffic mihomoTraffic

func (t *mihomoTraffic) startSession() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.baseUp, t.baseDown = statistic.DefaultManager.Total()
	t.directUp.Store(0)
	t.directDown.Store(0)
	t.offExitUp.Store(0)
	t.offExitDown.Store(0)
	t.shownUp, t.shownDown = 0, 0
	t.exitUp, t.exitDown = 0, 0
}

// A DIRECT byte is counted as it is read, before the manager's total sees the
// chunk, so the difference can dip by a chunk for a moment. The totals are
// cumulative, so what was reported once is never taken back.
func (t *mihomoTraffic) proxied() (uint64, uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	up, down := statistic.DefaultManager.Total()
	up -= t.baseUp + t.directUp.Load()
	down -= t.baseDown + t.directDown.Load()
	t.shownUp = max(t.shownUp, uint64(max(up, 0)))
	t.shownDown = max(t.shownDown, uint64(max(down, 0)))
	return t.shownDown, t.shownUp
}

// carriedByExit is the bytes the main exit's outbounds carried, as the manager
// counts them: what proxied() reports less what went to REJECT and to the
// servers a route names. Those would otherwise read as proof that the exit the
// liveness probe goes through is alive.
func (t *mihomoTraffic) carriedByExit() (rx, tx uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	up, down := statistic.DefaultManager.Total()
	up -= t.baseUp + t.directUp.Load() + t.offExitUp.Load()
	down -= t.baseDown + t.directDown.Load() + t.offExitDown.Load()
	t.exitUp = max(t.exitUp, uint64(max(up, 0)))
	t.exitDown = max(t.exitDown, uint64(max(down, 0)))
	return t.exitDown, t.exitUp
}

type mihomoLeaf int

const (
	mihomoLeafDirect mihomoLeaf = iota
	mihomoLeafLocal
	mihomoLeafGroup
	mihomoLeafServer
)

// The off-exit count and the reset share this split: only a server leaf is closed.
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

// The adapter is swapped inside the parsed proxy rather than the proxy
// replaced, so every group and the GLOBAL selector, built from that same
// proxy, reach the counted one too. A group is left as it is: its bytes are its
// members'. exitNames are the proxies the main exit is made of.
func countMihomoOffExit(cfg *mihomoCfg.Config, t *mihomoTraffic, exitNames []string) {
	for name, proxy := range cfg.Proxies {
		leaf, ok := proxy.(*adapter.Proxy)
		if !ok || slices.Contains(exitNames, name) {
			continue
		}
		switch mihomoLeafClass(leaf.Type()) {
		case mihomoLeafGroup:
			continue
		case mihomoLeafDirect:
			leaf.ProxyAdapter = &countingAdapter{ProxyAdapter: leaf.ProxyAdapter, up: &t.directUp, down: &t.directDown}
		default:
			leaf.ProxyAdapter = &countingAdapter{ProxyAdapter: leaf.ProxyAdapter, up: &t.offExitUp, down: &t.offExitDown}
		}
	}
}

type countingAdapter struct {
	C.ProxyAdapter
	up, down *atomic.Int64
}

// mihomo's own dials (its DNS client's, say) are INNER and skip the manager's
// totals, so they are not taken out of them either.
func (a *countingAdapter) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	c, err := a.ProxyAdapter.DialContext(ctx, metadata)
	if err != nil || metadata.Type == C.INNER {
		return c, err
	}
	return &countedConn{Conn: c, up: a.up, down: a.down}, nil
}

func (a *countingAdapter) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	pc, err := a.ProxyAdapter.ListenPacketContext(ctx, metadata)
	if err != nil || metadata.Type == C.INNER {
		return pc, err
	}
	return &countedPacketConn{PacketConn: pc, up: a.up, down: a.down}, nil
}

// countedConn counts on every path the relay takes: plain and buffer reads
// and writes, and the count functions it collects when it unwraps a
// connection for a direct copy. It is not replaceable, or the relay would
// unwrap past it and the bytes would go uncounted.
type countedConn struct {
	C.Conn
	up, down *atomic.Int64
}

func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.down.Add(int64(n))
	return n, err
}

func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.up.Add(int64(n))
	return n, err
}

func (c *countedConn) ReadBuffer(buffer *buf.Buffer) error {
	err := c.Conn.ReadBuffer(buffer)
	c.down.Add(int64(buffer.Len()))
	return err
}

func (c *countedConn) WriteBuffer(buffer *buf.Buffer) error {
	n := buffer.Len()
	err := c.Conn.WriteBuffer(buffer)
	c.up.Add(int64(n))
	return err
}

func (c *countedConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	return c.Conn, []N.CountFunc{func(n int64) { c.down.Add(n) }}
}

func (c *countedConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	return c.Conn, []N.CountFunc{func(n int64) { c.up.Add(n) }}
}

func (c *countedConn) ReaderReplaceable() bool { return false }

func (c *countedConn) WriterReplaceable() bool { return false }

func (c *countedConn) Upstream() any { return c.Conn }

type countedPacketConn struct {
	C.PacketConn
	up, down *atomic.Int64
}

func (c *countedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	c.down.Add(int64(n))
	return n, addr, err
}

func (c *countedPacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	data, put, addr, err := c.PacketConn.WaitReadFrom()
	c.down.Add(int64(len(data)))
	return data, put, addr, err
}

func (c *countedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(b, addr)
	c.up.Add(int64(n))
	return n, err
}

func (c *countedPacketConn) Upstream() any { return c.PacketConn }
