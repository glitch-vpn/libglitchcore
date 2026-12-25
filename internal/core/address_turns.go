//go:build !no_xray

package core

import (
	"context"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"golang.org/x/sync/errgroup"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

// poolTurn is the least a pool's turn lasts: xray measures the members about once
// a minute, and until then sends everything to the first.
const poolTurn = 70 * time.Second

// addressTurns are the addresses an xray session dials its servers at. A name the
// device's resolvers give no address for is asked of the second one as it is
// dialed. A false address can look like any other, so a session that was never up
// asks the second resolver once and dials the two by turns, one for each reset the
// liveness loop makes, until one carries a probe.
type addressTurns struct {
	dns  dnsconfig.Config
	pool bool

	mu       sync.Mutex
	servers  map[string]*turnServer // by outbound tag
	settled  bool
	onSecond bool
	turned   time.Time
}

type turnServer struct {
	host   string
	first  net.IP // the device's answer, nil while it has given none
	second net.IP // nil unless it is another public address
	same   bool   // the second resolver has nothing to add
	ask    lookupPause

	finding chan struct{} // holds a token while a dial looks the name up
	found   net.IP        // the second resolver's answer, nil where the device has one
	look    lookupPause
}

// newAddressTurns takes the servers of the main exit that a stranger cannot pass
// for: any other would hand its password to whoever a wrong address leads to.
func newAddressTurns(res *xrayconfig.BuildResult, found map[string]net.IP, session dnsconfig.Config) *addressTurns {
	t := &addressTurns{dns: session, pool: len(res.OutboundTags) > 1, servers: map[string]*turnServer{}}
	for i, tag := range res.OutboundTags {
		host, outbounds := res.Servers[i], res.Config.OutboundConfigs
		own := slices.IndexFunc(outbounds, func(ob xrayConf.OutboundDetourConfig) bool { return ob.Tag == tag })
		if net.ParseIP(host) == nil && xrayconfig.ProvesItself(&outbounds[own]) {
			t.servers[tag] = &turnServer{host: host, first: found[host], finding: make(chan struct{}, 1)}
		}
	}
	return t
}

// route is the way to the server of one outbound, below TLS, REALITY and the Host
// header, so the handshake is the same in both turns.
func (t *addressTurns) route(tag string) xraydialer.SocketRoute {
	server := t.servers[tag]
	if server == nil {
		return xrayServerRoute
	}
	return func(ctx context.Context, destination xrayNet.Destination) (xrayNet.Destination, string, error) {
		named := destination.Address.Family().IsDomain()
		t.mu.Lock()
		// An XHTTP download's server is another one, dialed by the same outbound.
		own := named && strings.EqualFold(destination.Address.Domain(), server.host) ||
			!named && server.first.Equal(destination.Address.IP())
		var at net.IP
		if t.onSecond {
			at = server.second
		}
		t.mu.Unlock()
		if own && named && at == nil {
			at = t.find(ctx, server)
		}
		if own && at != nil {
			destination.Address = xrayNet.IPAddress(at)
		}
		if xrayServerRoute == nil {
			return destination, "", nil
		}
		return xrayServerRoute(ctx, destination)
	}
}

// find is the second resolver's address for a name the device's resolvers give
// none for. It is nil for a name they know, which is left to the dial: that one
// tries every address of the name.
func (t *addressTurns) find(ctx context.Context, s *turnServer) net.IP {
	select {
	case s.finding <- struct{}{}:
		defer func() { <-s.finding }()
	case <-ctx.Done():
		return nil
	}
	if time.Now().Before(s.look.until) {
		return s.found
	}
	s.found = nil
	asking, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := lookupServer(asking, s.host, dns.TypeA)
	if err != nil && asking.Err() == nil {
		ips, err = lookupServer(asking, s.host, dns.TypeAAAA)
	}
	if err == nil && !leadsNowhere(ips[0]) {
		t.mu.Lock()
		if s.first == nil {
			s.first = ips[0]
		}
		t.mu.Unlock()
	} else if s.found, err = askSecondResolver(ctx, s.host, t.dns); err != nil {
		if ctx.Err() == nil {
			s.look.failed(err)
		}
		return nil
	}
	s.look = lookupPause{until: time.Now().Add(time.Minute)}
	return s.found
}

// beforeReset gives the other address its turn, before the connections are dialed
// anew because the link reads down.
func (t *addressTurns) beforeReset(ctx context.Context) {
	var unknown []*turnServer
	t.mu.Lock()
	for _, server := range t.servers {
		if !t.settled && !server.same && server.second == nil && server.first != nil && !isLocalAddress(server.first) && time.Now().After(server.ask.until) {
			unknown = append(unknown, server)
		}
	}
	t.mu.Unlock()
	asking, cancel := context.WithTimeout(ctx, secondLookupLimit)
	defer cancel()
	var lookups errgroup.Group
	lookups.SetLimit(8)
	for _, server := range unknown {
		lookups.Go(func() error {
			ip, err := askSecondResolver(asking, server.host, t.dns)
			t.mu.Lock()
			defer t.mu.Unlock()
			switch {
			case err != nil:
				server.ask.failed(err)
			case ip.Equal(server.first) || isLocalAddress(ip):
				server.same = true
			default:
				server.second = ip
			}
			return nil
		})
	}
	_ = lookups.Wait()
	t.mu.Lock()
	defer t.mu.Unlock()
	known := false
	for _, server := range t.servers {
		known = known || server.second != nil
	}
	if t.settled || !known || t.pool && !t.turned.IsZero() && time.Since(t.turned) < poolTurn {
		return
	}
	t.onSecond, t.turned = !t.onSecond, time.Now()
	log.Printf("[liveness] no server has answered since the start: dialing the address of the other resolver (second: %v)", t.onSecond)
}

// linkUp keeps the address in use until the session ends. Bytes alone do not
// prove it right after a turn: they can belong to the address before.
func (t *addressTurns) linkUp(proven bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.settled = t.settled || proven || time.Since(t.turned) > 5*time.Second
}

// isLocalAddress: no network was seen to answer falsely with one, and a home
// server that is slow to come back must not wait for a stranger's turn.
func isLocalAddress(ip net.IP) bool {
	addr, _ := netip.AddrFromSlice(ip)
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(addr)
}
