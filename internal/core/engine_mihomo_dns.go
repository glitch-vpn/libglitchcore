//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	mihomoConfig "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
)

// The listener normally launches DNS in a goroutine that reads the current
// service. Admit it here so no old request can start against a new service.
type mihomoDNSRelay struct {
	mu     sync.Mutex
	paused bool
	active *mihomoDNSWork
	// applying is set while a reset has mihomo replace the resolver service. The
	// config's own lookups run then. An app's query, let through just before the
	// gate shut, does not.
	applying atomic.Bool
}

type mihomoDNSWork struct {
	life    context.Context
	cancel  context.CancelFunc
	jobs    sync.WaitGroup
	sockets flowBook
	retire  sync.Once
}

func (r *mihomoRun) admitDNS(config *mihomoConfig.Config) *mihomoDNSWork {
	d := &r.dns
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused || r.session.over.Load() || r.life.Err() != nil || (config != nil && config != r.config) {
		return nil
	}
	if d.active == nil {
		life, cancel := context.WithCancel(r.life)
		d.active = &mihomoDNSWork{life: life, cancel: cancel}
	}
	d.active.jobs.Add(1)
	return d.active
}

func (d *mihomoDNSRelay) pause() {
	d.mu.Lock()
	d.paused = true
	active := d.active
	d.mu.Unlock()
	if active != nil {
		active.retire.Do(func() {
			active.cancel()
			active.sockets.end(everyFlow)
			active.jobs.Wait()
		})
	}
}

func (d *mihomoDNSRelay) resume() {
	d.mu.Lock()
	d.active = nil
	d.paused = false
	d.mu.Unlock()
}

func (r *mihomoRun) relayDNS(query *buf.Buffer, destination metadata.Socksaddr, replies func(network.PacketConn) network.PacketWriter) {
	work := r.admitDNS(nil)
	if work == nil {
		query.Release()
		return
	}
	if r.dns.applying.Load() {
		work.jobs.Done()
		query.Release()
		return
	}
	writer := replies(nil)
	go func() {
		defer work.jobs.Done()
		defer query.Release()
		ctx, cancel := context.WithTimeout(work.life, resolver.DefaultDnsRelayTimeout)
		defer cancel()
		if ctx.Err() != nil {
			return
		}
		options := network.ReadWaitOptions{
			MTU:           resolver.SafeDnsPacketSize,
			FrontHeadroom: network.CalculateFrontHeadroom(writer),
			RearHeadroom:  network.CalculateRearHeadroom(writer),
		}
		answer := options.NewPacketBuffer()
		msg, err := resolver.RelayDnsPacket(ctx, query.Bytes(), answer.FreeBytes())
		if err != nil || ctx.Err() != nil || r.session.over.Load() || len(msg) > answer.FreeLen() {
			answer.Release()
			return
		}
		_, _ = answer.Write(msg)
		options.PostReturn(answer)
		if err := writer.WritePacket(answer, destination); err != nil {
			answer.Release()
		}
	}()
}

// A resolver can refresh or retry after its caller has returned. A proxy
// name alone would select the next configuration's exit at dial time.
func (r *mihomoRun) bindDNS(config *mihomoConfig.Config) error {
	d := config.DNS
	if d == nil {
		return nil
	}
	lists := [][]dns.NameServer{d.NameServer, d.Fallback, d.DefaultNameserver, d.ProxyServerNameserver, d.DirectNameServer}
	for _, policies := range [][]dns.Policy{d.NameServerPolicy, d.ProxyServerPolicy} {
		for _, policy := range policies {
			lists = append(lists, policy.NameServers)
		}
	}
	exits := make(map[string]*mihomoDNSExit)
	for _, servers := range lists {
		for i := range servers {
			server := &servers[i]
			if server.Net == "easytier" && server.Addr == mihomoconfig.DeviceResolverName {
				server.Addr = r.deviceResolverName()
				continue
			}
			name := server.ProxyName
			if exits[name] == nil {
				var proxy C.ProxyAdapter
				if name == "" {
					proxy = directDNS(d)
				} else {
					proxy = config.Proxies[name]
				}
				if proxy == nil {
					return errors.New("unknown DNS proxy")
				}
				exits[name] = &mihomoDNSExit{ProxyAdapter: proxy, run: r, config: config}
			}
			server.ProxyAdapter = exits[name]
		}
	}
	return nil
}

// A plain nameserver must stay direct even if the proxy table changes.
// DNSDialer selects one IP for L3 adapters. Keep TCP hostname resolution
// inside admission and let the regular dialer try all bootstrap answers.
type mihomoDirectDNS struct {
	*outbound.Direct
	bootstrap func() resolver.Resolver
}

func directDNS(d *mihomoConfig.DNS) *mihomoDirectDNS {
	return &mihomoDirectDNS{
		Direct: outbound.NewDirect(),
		bootstrap: sync.OnceValue(func() resolver.Resolver {
			// The parser requires literal addresses for the default servers.
			// Mirror NewResolver's default resolver, using our guarded transports.
			return dns.NewResolver(dns.Config{
				Main: d.DefaultNameserver, IPv6Timeout: d.IPv6Timeout,
				CacheAlgorithm: d.CacheAlgorithm, CacheMaxSize: d.CacheMaxSize,
			}).Resolver
		}),
	}
}

func (*mihomoDirectDNS) IsL3Protocol(*C.Metadata) bool { return false }

func (d *mihomoDirectDNS) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	// A nil resolver would select the global proxy resolver even for literals.
	var bootstrap resolver.Resolver = new(dns.Resolver)
	if m.Host != "" {
		bootstrap = d.bootstrap()
	}
	conn, err := dialer.DialContext(ctx, "tcp", m.RemoteAddress(), dialer.WithResolver(bootstrap))
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, d), nil
}

func (d *mihomoDirectDNS) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	if !m.Resolved() {
		return nil, errors.New("missing DNS server address")
	}
	// DNSDialer already resolved UDP with its bootstrap. Keep the socket
	// connected so only the chosen resolver can answer.
	conn, err := dialer.DialContext(ctx, "udp", m.AddrPort().String(), dialer.WithResolver(new(dns.Resolver)))
	if err != nil {
		return nil, err
	}
	return outbound.NewPacketConn(connectedDNS{conn}, d), nil
}

type connectedDNS struct{ net.Conn }

func (c connectedDNS) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

func (c connectedDNS) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.Write(b)
}

type mihomoDNSExit struct {
	C.ProxyAdapter
	run    *mihomoRun
	config *mihomoConfig.Config
}

func (e *mihomoDNSExit) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	work := e.run.admitDNS(e.config)
	if work == nil {
		return nil, errSessionEnded
	}
	defer work.jobs.Done()
	dial, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(work.life, cancel)
	defer stop()
	m.SpecialProxy = e.Name() // as mihomo's own DNS dialer names the exit
	conn, err := e.ProxyAdapter.DialContext(dial, m)
	if err != nil {
		return nil, err
	}
	socket := &mihomoDNSTCP{Conn: conn, sockets: &work.sockets}
	if !work.sockets.add(socket) {
		_ = conn.Close()
		return nil, errSessionEnded
	}
	return socket, nil
}

func (e *mihomoDNSExit) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	work := e.run.admitDNS(e.config)
	if work == nil {
		return nil, errSessionEnded
	}
	defer work.jobs.Done()
	dial, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(work.life, cancel)
	defer stop()
	m.SpecialProxy = e.Name()
	conn, err := e.ProxyAdapter.ListenPacketContext(dial, m)
	if err != nil {
		return nil, err
	}
	socket := &mihomoDNSUDP{PacketConn: conn, sockets: &work.sockets}
	if !work.sockets.add(socket) {
		_ = conn.Close()
		return nil, errSessionEnded
	}
	return socket, nil
}

type mihomoDNSTCP struct {
	C.Conn
	sockets *flowBook
}

func (c *mihomoDNSTCP) Close() error {
	defer c.sockets.forget(c)
	return c.Conn.Close()
}

type mihomoDNSUDP struct {
	C.PacketConn
	sockets *flowBook
}

func (c *mihomoDNSUDP) Close() error {
	defer c.sockets.forget(c)
	return c.PacketConn.Close()
}
