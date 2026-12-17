//go:build !no_mihomo

package core

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
)

// mihomoGate holds the tunnel's flows while mihomo takes a config: it drops
// every flow that arrives meanwhile, and its resolver is between two.
var mihomoGate flowGate

// flowGate lets flows through, or holds them while it is shut. shuts counts how
// often it was: one that was let through just before can be refused behind it.
type flowGate struct {
	mu     sync.Mutex
	opened chan struct{} // closed as the gate opens; nil while it stands open
	held   []func()      // the datagrams' deliveries
	shuts  int
}

// heldDatagrams bounds what waits for the gate; the rest are dropped, as UDP
// allows.
const heldDatagrams = 1024

func (g *flowGate) shut() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.opened = make(chan struct{})
	g.shuts++
}

func (g *flowGate) open() {
	g.mu.Lock()
	held := g.held
	g.held = nil
	close(g.opened)
	g.opened = nil
	g.mu.Unlock()
	for _, deliver := range held {
		deliver()
	}
}

// wait returns once the gate is open, with how often it had been shut by then.
func (g *flowGate) wait() (shuts int) {
	for {
		g.mu.Lock()
		opened, shuts := g.opened, g.shuts
		g.mu.Unlock()
		if opened == nil {
			return shuts
		}
		<-opened
	}
}

func (g *flowGate) shutSince(shuts int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.shuts != shuts
}

// pass runs deliver, now or as the gate opens. False is a delivery there was no
// room to hold.
func (g *flowGate) pass(deliver func()) bool {
	g.mu.Lock()
	if g.opened == nil {
		g.mu.Unlock()
		deliver()
		return true
	}
	defer g.mu.Unlock()
	if len(g.held) >= heldDatagrams {
		return false
	}
	g.held = append(g.held, deliver)
	return true
}

// mihomoTunFlows takes the tunnel's flows into mihomo through its own TUN
// listener's handler, for the session of run.
type mihomoTunFlows struct {
	run     *mihomoRun
	handler *sing_tun.ListenerHandler
}

var _ sessionFlows = (*mihomoTunFlows)(nil)

func (f *mihomoTunFlows) NewConnection(ctx context.Context, conn net.Conn, flow metadata.Metadata) error {
	mihomoGate.wait()
	return f.handler.NewConnection(ctx, conn, flow)
}

func (f *mihomoTunFlows) NewPacket(ctx context.Context, key netip.AddrPort, datagram *buf.Buffer, flow metadata.Metadata, replies func(network.PacketConn) network.PacketWriter) {
	if !mihomoGate.pass(func() { f.handler.NewPacket(ctx, key, datagram, flow, replies) }) {
		datagram.Release()
	}
}

// takeDatagram: mihomo keeps a socket's datagrams on one outbound, so a pair is
// told by where the socket's first one went.
func (f *mihomoTunFlows) takeDatagram(key netip.AddrPort, datagram *buf.Buffer, flow metadata.Metadata, replies func(network.PacketConn) network.PacketWriter) bool {
	open, ok := f.run.sockets.Load(netip.AddrPortFrom(key.Addr().Unmap(), key.Port()))
	if !ok || !open.(*mihomoUDPFlow).goesTo(flow.Destination.AddrPort()) {
		return false
	}
	f.NewPacket(context.Background(), key, datagram, flow, replies)
	return true
}

// mihomoDoor is mihomo's tunnel as the gate's flows enter it. One that was let
// through as the gate shut finds the tunnel suspended, and mihomo drops it
// untouched; the door takes it in again.
type mihomoDoor struct{ C.Tunnel }

// reentryWait is how long a refused datagram waits before it is tried again: the
// end of the flow that refused it takes a moment.
const reentryWait = 10 * time.Millisecond

func (d mihomoDoor) HandleTCPConn(conn net.Conn, flow *C.Metadata) {
	for {
		shuts := mihomoGate.wait()
		entering := &enteringConn{Conn: conn}
		d.Tunnel.HandleTCPConn(entering, flow)
		if !entering.refused.Load() {
			return
		}
		if !mihomoGate.shutSince(shuts) {
			_ = conn.Close()
			return
		}
	}
}

// enteringConn keeps a connection open that is closed before its first use.
type enteringConn struct {
	net.Conn
	used, refused atomic.Bool
}

func (c *enteringConn) Read(b []byte) (int, error) {
	c.used.Store(true)
	return c.Conn.Read(b)
}

func (c *enteringConn) Write(b []byte) (int, error) {
	c.used.Store(true)
	return c.Conn.Write(b)
}

func (c *enteringConn) SetDeadline(t time.Time) error {
	c.used.Store(true)
	return c.Conn.SetDeadline(t)
}

func (c *enteringConn) SetReadDeadline(t time.Time) error {
	c.used.Store(true)
	return c.Conn.SetReadDeadline(t)
}

func (c *enteringConn) Close() error {
	if !c.used.Load() {
		c.refused.Store(true)
		return nil
	}
	return c.Conn.Close()
}

// Upstream and the two after it let a relay copy past the wrapper.
func (c *enteringConn) Upstream() any         { return c.Conn }
func (*enteringConn) ReaderReplaceable() bool { return true }
func (*enteringConn) WriterReplaceable() bool { return true }

func (d mihomoDoor) HandleUDPPacket(packet C.UDPPacket, flow *C.Metadata) {
	d.Tunnel.HandleUDPPacket(&enteringPacket{UDPPacket: packet, flow: flow, door: d}, flow)
}

// enteringPacket is tried once more when it is dropped unread: by a suspended
// tunnel, or by a flow that was ending as it arrived.
type enteringPacket struct {
	C.UDPPacket
	flow          *C.Metadata
	door          mihomoDoor
	read, retried atomic.Bool
}

func (p *enteringPacket) Data() []byte {
	p.read.Store(true)
	return p.UDPPacket.Data()
}

func (p *enteringPacket) Drop() {
	if p.read.Load() || p.retried.Swap(true) {
		p.UDPPacket.Drop()
		return
	}
	time.AfterFunc(reentryWait, func() {
		if !mihomoGate.pass(func() { p.door.Tunnel.HandleUDPPacket(p, p.flow) }) {
			p.UDPPacket.Drop()
		}
	})
}
