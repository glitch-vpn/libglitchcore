package mihomoconfig

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
)

// parseAdapter builds the outbound of p, which leaves through via, or directly
// where that is nil.
func parseAdapter(p map[string]any, via C.Dialer) (C.Proxy, error) {
	if p["type"] != "mieru" {
		var options []adapter.ProxyOption
		if via != nil {
			options = append(options, adapter.WithDialerForAPI(via))
		}
		proxy, err := adapter.ParseProxy(p, options...)
		if err != nil {
			return nil, err
		}
		return proxy, completeAdapter(proxy, p)
	}
	sockets := &mieruSockets{open: map[io.Closer]struct{}{}}
	proxy, err := adapter.ParseProxy(p, adapter.WithDialerForAPI(sockets))
	if err != nil {
		return nil, err
	}
	native := proxy.Adapter()
	if via == nil {
		via = dialer.NewDialer(native.(outbound.ProxyAdapter).DialOptions()...)
	}
	sockets.Dialer = via
	m := &mieruAdapter{ProxyAdapter: native, sockets: sockets}
	m.life, m.end = context.WithCancel(context.Background())
	proxy.(*adapter.Proxy).ProxyAdapter = m
	return proxy, nil
}

// completeAdapter wraps the outbound that needs more than mihomo gives it.
func completeAdapter(proxy C.Proxy, settings map[string]any) error {
	switch proxy.Type() {
	case C.WireGuard:
		return raiseBeforeUse(proxy, settings)
	case C.Tuic:
		return endWithOutbound(proxy)
	}
	return nil
}

// mieruAdapter keeps the waits of mieru's client from its callers. The client
// gives a handshake ten seconds whatever its context says, spends up to a
// second on closing each flow, starts again when it is dialed after its close,
// and leaves its sockets to a read that may last two minutes.
type mieruAdapter struct {
	C.ProxyAdapter
	sockets *mieruSockets
	life    context.Context
	end     context.CancelFunc
	dials   sync.WaitGroup // added to under sockets.mu, before the close
}

func (m *mieruAdapter) DialContext(ctx context.Context, md *C.Metadata) (C.Conn, error) {
	conn, err := dialMieru(ctx, m, md, m.ProxyAdapter.DialContext)
	if err != nil {
		return nil, err
	}
	return mieruFlow{conn}, nil
}

func (m *mieruAdapter) ListenPacketContext(ctx context.Context, md *C.Metadata) (C.PacketConn, error) {
	conn, err := dialMieru(ctx, m, md, m.ProxyAdapter.ListenPacketContext)
	if err != nil {
		return nil, err
	}
	return mieruPacketFlow{conn}, nil
}

// dialMieru returns when ctx ends. The client's dial runs on to its own end,
// since the socket under it may carry other flows.
func dialMieru[T io.Closer](ctx context.Context, m *mieruAdapter, md *C.Metadata, dial func(context.Context, *C.Metadata) (T, error)) (T, error) {
	var none T
	if !m.begin() {
		return none, net.ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(m.life, cancel)()
	type result struct {
		conn T
		err  error
	}
	results := make(chan result)
	own := md.Clone()
	go func() {
		defer m.dials.Done()
		conn, err := dial(ctx, own)
		select {
		case results <- result{conn, err}:
		case <-ctx.Done():
			if err == nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case r := <-results:
		md.DstIP = own.DstIP
		if r.err != nil && m.life.Err() != nil {
			// The client reports a socket closed under it as the server's EOF.
			r.err = net.ErrClosed
		}
		return r.conn, r.err
	case <-ctx.Done():
		if m.life.Err() != nil {
			return none, net.ErrClosed
		}
		return none, ctx.Err()
	}
}

func (m *mieruAdapter) begin() bool {
	m.sockets.mu.Lock()
	defer m.sockets.mu.Unlock()
	if m.sockets.open == nil {
		return false
	}
	m.dials.Add(1)
	return true
}

// Close closes the sockets. The client, which would wait for each flow on
// them, is left to end by itself, after the last dial that could start it anew.
func (m *mieruAdapter) Close() error {
	open := m.sockets.retire()
	if open == nil {
		return nil
	}
	m.end()
	for socket := range open {
		_ = socket.Close()
	}
	go func() {
		m.dials.Wait()
		_ = m.ProxyAdapter.Close()
	}()
	return nil
}

type mieruFlow struct{ C.Conn }

// Upstream shows mihomo a flow whose request waits for the first bytes. It sends
// the request then, or a server that speaks first would never hear of it.
func (f mieruFlow) Upstream() any { return f.Conn }

func (f mieruFlow) Close() error {
	go func() { _ = f.Conn.Close() }()
	return nil
}

type mieruPacketFlow struct{ C.PacketConn }

func (f mieruPacketFlow) Close() error {
	go func() { _ = f.PacketConn.Close() }()
	return nil
}

// mieruSockets dials for mieru's client and holds what it opened. open is nil
// once the adapter is closed.
type mieruSockets struct {
	C.Dialer
	mu   sync.Mutex
	open map[io.Closer]struct{}
}

func (s *mieruSockets) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := s.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	conn := &mieruConn{Conn: c, sockets: s}
	conn.silence = time.AfterFunc(mieruSilence, func() {
		s.forget(conn)
		_ = c.Close()
	})
	return conn, s.keep(conn)
}

func (s *mieruSockets) ListenPacket(ctx context.Context, network, address string, remote netip.AddrPort) (net.PacketConn, error) {
	c, err := s.Dialer.ListenPacket(ctx, network, address, remote)
	if err != nil {
		return nil, err
	}
	conn := &mieruPacketConn{c, s}
	return conn, s.keep(conn)
}

func (s *mieruSockets) keep(socket io.Closer) error {
	s.mu.Lock()
	kept := s.open != nil
	if kept {
		s.open[socket] = struct{}{}
	}
	s.mu.Unlock()
	if !kept {
		_ = socket.Close()
		return net.ErrClosed
	}
	return nil
}

func (s *mieruSockets) forget(socket io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, socket)
}

func (s *mieruSockets) retire() map[io.Closer]struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	open := s.open
	s.open = nil
	return open
}

// mieruSilence is how long a server may say nothing on a new connection. The
// client keeps one open for as long as a handshake that failed on it is
// unanswered, and gives each handshake ten seconds.
const mieruSilence = 30 * time.Second

type mieruConn struct {
	net.Conn
	sockets *mieruSockets
	silence *time.Timer
}

func (c *mieruConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.silence.Stop()
	}
	return n, err
}

func (c *mieruConn) Close() error {
	c.silence.Stop()
	c.sockets.forget(c)
	return c.Conn.Close()
}

type mieruPacketConn struct {
	net.PacketConn
	sockets *mieruSockets
}

func (c *mieruPacketConn) Close() error {
	c.sockets.forget(c)
	return c.PacketConn.Close()
}
