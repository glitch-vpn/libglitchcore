//go:build !no_mihomo

package core

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
)

// mihomoGate holds the tunnel's flows while mihomo takes a config.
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
	if f.run.session.over.Load() || !f.run.ingress.add(conn) {
		_ = conn.Close()
		return errSessionEnded
	}
	defer f.run.ingress.forget(conn)
	flowCtx, done := f.run.dialContext(ctx)
	defer done()
	return f.handler.NewConnection(flowCtx, conn, flow)
}

func (f *mihomoTunFlows) NewPacket(_ context.Context, key netip.AddrPort, datagram *buf.Buffer, flow metadata.Metadata, replies func(network.PacketConn) network.PacketWriter) {
	if !mihomoGate.pass(func() {
		if f.run.session.over.Load() {
			datagram.Release()
			return
		}
		if f.handler.ShouldHijackDns(flow.Destination.AddrPort()) {
			f.run.relayDNS(datagram, flow.Destination, replies)
			return
		}
		f.handler.NewPacket(f.run.life, key, datagram, flow, replies)
	}) {
		datagram.Release()
	}
}

// mihomoDoor is mihomo's tunnel as the gate's flows enter it. One that was let
// through as the gate shut finds the tunnel suspended, and mihomo drops it
// untouched; the door takes it in again.
type mihomoDoor struct {
	C.Tunnel
	run *mihomoRun
}

func (d mihomoDoor) ended() bool {
	return d.run != nil && (d.run.session.over.Load() || d.run.life.Err() != nil)
}

// reentryWait is how long a refused datagram waits before it is tried again: the
// end of the flow that refused it takes a moment.
const reentryWait = 10 * time.Millisecond

func (d mihomoDoor) HandleTCPConn(conn net.Conn, flow *C.Metadata) {
	for {
		shuts := mihomoGate.wait()
		if d.ended() {
			_ = conn.Close()
			return
		}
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
	p := &enteringPacket{UDPPacket: packet, flow: flow, door: d}
	if d.run != nil {
		flow.RawSrcAddr = mihomoUDPSource{packet.LocalAddr(), &d.run.udp}
	}
	p.submit()
}

func (p *enteringPacket) submit() {
	if p.door.ended() {
		p.UDPPacket.Drop()
		return
	}
	if run := p.door.run; run != nil {
		if !run.udp.start() {
			p.UDPPacket.Drop()
			return
		}
		defer run.udp.active.Done()
	}
	p.door.Tunnel.HandleUDPPacket(p, p.flow)
}

// enteringPacket is tried once more when it is dropped unread: by a suspended
// tunnel, or by a flow that was ending as it arrived.
type enteringPacket struct {
	C.UDPPacket
	flow          *C.Metadata
	door          mihomoDoor
	read, retried atomic.Bool
}

// mihomo keys its process-wide NAT by LocalAddr().String().
func (p *enteringPacket) LocalAddr() net.Addr {
	addr := p.UDPPacket.LocalAddr()
	if run := p.door.run; run != nil {
		return N.NewCustomAddr(C.TUN.String(), run.udp.prefix+addr.String(), addr)
	}
	return addr
}

func (p *enteringPacket) WriteBack(b []byte, addr net.Addr) (int, error) {
	if run := p.door.run; run != nil {
		if p.door.ended() || !run.udp.start() {
			return 0, errSessionEnded
		}
		defer run.udp.active.Done()
	}
	return p.UDPPacket.WriteBack(b, addr)
}

func (p *enteringPacket) Data() []byte {
	p.read.Store(true)
	return p.UDPPacket.Data()
}

func (p *enteringPacket) Drop() {
	if p.door.ended() || p.read.Load() || p.retried.Swap(true) {
		p.UDPPacket.Drop()
		return
	}
	time.AfterFunc(reentryWait, func() {
		if !mihomoGate.pass(p.submit) {
			p.UDPPacket.Drop()
		}
	})
}
