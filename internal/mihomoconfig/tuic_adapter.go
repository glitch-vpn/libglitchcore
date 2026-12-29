package mihomoconfig

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tuic"
	"github.com/metacubex/quic-go"
)

// tuicAdapter ends the connections to its server with the outbound. mihomo's
// TUIC outbound has no close: it leaves them to the finalizers of its clients,
// which never run, since each client reaches itself through the outbound that
// dials for it.
type tuicAdapter struct {
	C.ProxyAdapter
	life          context.Context
	end           context.CancelFunc
	forgetClients func()
	behindHop     bool

	mu   sync.Mutex
	open map[*quic.Conn]struct{}
}

// tuicCloseWait is how long a close waits for its connections to end. One that
// is stalled can stay past it, until its idle timeout.
const tuicCloseWait = time.Second

// hopLinger is how long the path through a hop outlives the connection on it.
// A SOCKS or a QUIC hop drops the last datagram, which tells the server of the
// close, when the path ends right behind it.
const hopLinger = 100 * time.Millisecond

type lingeringDialer struct{ C.Dialer }

func (d lingeringDialer) ListenPacket(ctx context.Context, network, address string, remote netip.AddrPort) (net.PacketConn, error) {
	path, err := d.Dialer.ListenPacket(ctx, network, address, remote)
	if err != nil {
		return nil, err
	}
	return lingeringPath{path}, nil
}

type lingeringPath struct{ net.PacketConn }

func (p lingeringPath) Close() error {
	time.AfterFunc(hopLinger, func() { _ = p.PacketConn.Close() })
	return nil
}

// endWithOutbound has the connections of a TUIC outbound end when it is closed.
// mihomo's pool of clients has no method for its dial and its lists, so they
// are replaced in its unexported fields. Any step panics on a mihomo that keeps
// them elsewhere.
func endWithOutbound(proxy C.Proxy) (err error) {
	defer func() {
		if changed := recover(); changed != nil {
			err = fmt.Errorf("find the clients in mihomo's TUIC outbound: %v", changed)
		}
	}()
	p := proxy.(*adapter.Proxy)
	inner := reflect.ValueOf(p.ProxyAdapter).Elem().FieldByName("ProxyAdapter").Interface()
	if mux, ok := inner.(*outbound.SingMux); ok {
		inner = mux.ProxyAdapter
	}
	own := inner.(*outbound.Tuic)
	pool := unexportedField(own, "client").Interface().(*tuic.PoolClient)
	dial := unexportedField(pool, "dialFn").Addr().Interface().(*tuic.DialFunc)
	tcp, udp := unexportedField(pool, "tcpClients"), unexportedField(pool, "udpClients")
	tcpMu := unexportedField(pool, "tcpClientsMutex").Addr().Interface().(*sync.Mutex)
	udpMu := unexportedField(pool, "udpClientsMutex").Addr().Interface().(*sync.Mutex)

	t := &tuicAdapter{ProxyAdapter: p.ProxyAdapter, open: map[*quic.Conn]struct{}{}}
	t.life, t.end = context.WithCancel(context.Background())
	t.forgetClients = func() {
		tcpMu.Lock()
		tcp.SetZero()
		tcpMu.Unlock()
		udpMu.Lock()
		udp.SetZero()
		udpMu.Unlock()
	}
	path := unexportedField(own.Base, "dialer").Addr().Interface().(*C.Dialer)
	if _, direct := (*path).(dialer.Dialer); !direct {
		*path, t.behindHop = lingeringDialer{*path}, true
	}
	connect := *dial
	*dial = func(ctx context.Context) (*quic.Conn, error) { return t.connect(ctx, connect) }
	p.ProxyAdapter = t
	return nil
}

// unexportedField is the named field of the struct that owner points to, open
// to reading and setting.
func unexportedField(owner any, name string) reflect.Value {
	field := reflect.ValueOf(owner).Elem().FieldByName(name)
	return reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem()
}

func (t *tuicAdapter) connect(ctx context.Context, dial tuic.DialFunc) (*quic.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(t.life, cancel)()
	conn, err := dial(ctx)

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.life.Err() != nil {
		// The pool may have made this client after the close. It is locked while it dials.
		go t.forgetClients()
		if err == nil {
			go func() { _ = conn.CloseWithError(0, "") }()
		}
		return nil, net.ErrClosed
	}
	if err != nil {
		return nil, err
	}
	t.open[conn] = struct{}{}
	context.AfterFunc(conn.Context(), func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		delete(t.open, conn)
	})
	return conn, nil
}

// Close also ends the dials under way. A client that the pool kept would keep
// the outbound in memory, and the session's config with it.
func (t *tuicAdapter) Close() error {
	t.mu.Lock()
	t.end()
	open := slices.Collect(maps.Keys(t.open))
	t.mu.Unlock()
	t.forgetClients()

	if len(open) > 0 {
		told := make(chan struct{}, len(open))
		for _, conn := range open {
			go func() {
				_ = conn.CloseWithError(0, "")
				told <- struct{}{}
			}()
		}
		timer := time.NewTimer(tuicCloseWait)
		defer timer.Stop()
	wait:
		for range open {
			select {
			case <-told:
			case <-timer.C:
				break wait
			}
		}
		if t.behindHop {
			time.Sleep(hopLinger) // whoever waits for this close ends the hop next
		}
	}
	return t.ProxyAdapter.Close()
}
