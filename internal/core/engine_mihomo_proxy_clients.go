//go:build !no_mihomo

package core

import (
	"context"
	"net"
	"sync"

	C "github.com/metacubex/mihomo/constant"
)

// proxyClients holds the connections the proxy-mode listener accepted, so that
// the session's end can close them: mihomo's listener closes only its own
// socket, and a connection kept over the stop is otherwise served by what is
// left of the engine, outside the tunnel.
type proxyClients struct {
	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

func newProxyClients() *proxyClients {
	return &proxyClients{conns: map[net.Conn]struct{}{}}
}

// admit reports whether conn may be served, and keeps it until it closes.
func (p *proxyClients) admit(conn net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[conn] = struct{}{}
	return true
}

func (p *proxyClients) forget(conn net.Conn) {
	p.mu.Lock()
	delete(p.conns, conn)
	p.mu.Unlock()
}

func (p *proxyClients) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// closeAll ends every client connection and refuses any later one.
func (p *proxyClients) closeAll() {
	p.mu.Lock()
	p.closed = true
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for conn := range conns {
		_ = conn.Close()
	}
}

// proxyListenConfig is the listen config of the proxy-mode listener: the
// sockets of its inner config, with the accepted connections kept.
type proxyListenConfig struct {
	inner   C.InboundListenConfig
	clients *proxyClients
}

func (c *proxyListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	listener, err := c.inner.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &proxyClientListener{Listener: listener, clients: c.clients}, nil
}

func (c *proxyListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return c.inner.ListenPacket(ctx, network, address)
}

type proxyClientListener struct {
	net.Listener
	clients *proxyClients
}

func (l *proxyClientListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var tracked net.Conn
		if tcp, ok := conn.(*net.TCPConn); ok {
			tracked = &proxyClientTCPConn{TCPConn: tcp, clients: l.clients}
		} else {
			tracked = &proxyClientConn{Conn: conn, clients: l.clients}
		}
		if l.clients.admit(tracked) {
			return tracked, nil
		}
		_ = conn.Close()
	}
}

// proxyClientTCPConn keeps *net.TCPConn's own methods, so that copying
// between sockets stays in the kernel.
type proxyClientTCPConn struct {
	*net.TCPConn
	clients *proxyClients
}

func (c *proxyClientTCPConn) Close() error {
	c.clients.forget(c)
	return c.TCPConn.Close()
}

type proxyClientConn struct {
	net.Conn
	clients *proxyClients
}

func (c *proxyClientConn) Close() error {
	c.clients.forget(c)
	return c.Conn.Close()
}

// proxyTunnel hands the listener's connections and datagrams to mihomo's
// tunnel until the session ends; one that arrives after is dropped.
type proxyTunnel struct {
	C.Tunnel
	clients *proxyClients
}

func (t proxyTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	if t.clients.isClosed() {
		_ = conn.Close()
		return
	}
	t.Tunnel.HandleTCPConn(conn, metadata)
}

func (t proxyTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	if t.clients.isClosed() {
		packet.Drop()
		return
	}
	t.Tunnel.HandleUDPPacket(packet, metadata)
}
