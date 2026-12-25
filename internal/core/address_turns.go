//go:build !no_xray

package core

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	xrayNet "github.com/xtls/xray-core/common/net"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

// poolTurn is the least a pool's turn lasts: xray measures the members about once
// a minute, and until then sends everything to the first.
const poolTurn = 70 * time.Second

const (
	turnLookupLimit = 3 * time.Second
	turnLookups     = 8
)

// addressTurns has an xray session whose link was never up dial its servers by
// turns at the address the first resolver gave and at the second resolver's: a
// network can answer with an address that looks like any other. Turns end with the
// first proof that a server answers, and what was dialed then stays, since a
// session that has worked knows its address is right.
type addressTurns struct {
	names *serverNames
	dns   dnsconfig.Config
	pool  bool

	mu       sync.Mutex
	servers  map[string]*turnServer // by outbound tag
	settled  bool
	onSecond bool
	turned   time.Time
}

type turnServer struct {
	host   string
	first  net.IP // as the config has it, nil where the outbound dials by name
	second net.IP
	done   bool // the second resolver has nothing to add
	missed int
	ask    time.Time // not before
}

// newAddressTurns takes the servers of the main exit that are given by a name and
// that a stranger cannot pass for. Of an HTTPS proxy a wrong address is not
// tried: xray shares its connections between instances by destination.
func newAddressTurns(names *serverNames, res *xrayconfig.BuildResult, session dnsconfig.Config) *addressTurns {
	t := &addressTurns{names: names, dns: session, pool: len(res.OutboundTags) > 1, servers: map[string]*turnServer{}}
	for i, tag := range res.OutboundTags {
		host := res.Servers[i]
		scheme, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(res.PoolLinks[i])), ":")
		proves, _ := names.proves(host)
		if net.ParseIP(host) != nil || !proves || !slices.Contains([]string{"vless", "vmess", "trojan", "ss"}, scheme) {
			continue
		}
		server := &turnServer{host: host}
		if given, ok := names.given(host); ok {
			if given.second || isLocalAddress(given.ips[0]) {
				continue
			}
			server.first = given.ips[0]
		}
		t.servers[tag] = server
	}
	return t
}

// isLocalAddress: no network was seen to answer falsely with one, and a home
// server that is slow to come back must not wait for a stranger's turn.
func isLocalAddress(ip net.IP) bool {
	addr, _ := netip.AddrFromSlice(ip)
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || carrierShared.Contains(addr)
}

var carrierShared = netip.MustParsePrefix("100.64.0.0/10")

// route is the way to the server of one outbound. The address is replaced below
// TLS, REALITY and the Host header, so the handshake is the same in both turns.
func (t *addressTurns) route(tag string, session xraydialer.SocketRoute) xraydialer.SocketRoute {
	server := t.servers[tag]
	if server == nil {
		return session
	}
	return func(ctx context.Context, destination xrayNet.Destination) (xrayNet.Destination, string, error) {
		t.mu.Lock()
		if t.onSecond && server.second != nil && server.isAt(destination.Address) {
			destination.Address = xrayNet.IPAddress(server.second)
		}
		t.mu.Unlock()
		return session(ctx, destination)
	}
}

// isAt tells the server from an XHTTP download's, which the same outbound dials.
func (s *turnServer) isAt(address xrayNet.Address) bool {
	if address.Family().IsDomain() {
		return strings.EqualFold(address.Domain(), s.host)
	}
	return s.first.Equal(address.IP())
}

// beforeReset gives the other address its turn, before the connections are dialed
// anew because the link reads down.
func (t *addressTurns) beforeReset(ctx context.Context) {
	t.mu.Lock()
	settled := t.settled
	t.mu.Unlock()
	if settled {
		return
	}
	t.lookUp(ctx)
	t.mu.Lock()
	defer t.mu.Unlock()
	known := false
	for _, server := range t.servers {
		known = known || server.second != nil
	}
	if !known || t.pool && !t.turned.IsZero() && time.Since(t.turned) < poolTurn {
		return
	}
	t.onSecond, t.turned = !t.onSecond, time.Now()
	which := "first"
	if t.onSecond {
		which = "second"
	}
	log.Printf("[liveness] no server has answered since the start: dialing what the %s resolver gave", which)
}

// lookUp asks the second resolver for the names it has not answered for yet.
func (t *addressTurns) lookUp(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, turnLookupLimit)
	defer cancel()
	due := map[string][]*turnServer{}
	t.mu.Lock()
	for _, server := range t.servers {
		if !server.done && server.second == nil && !time.Now().Before(server.ask) {
			host := canonicalHost(server.host)
			due[host] = append(due[host], server)
		}
	}
	t.mu.Unlock()
	slots := make(chan struct{}, turnLookups)
	var lookups sync.WaitGroup
	for host, servers := range due {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			lookups.Wait()
			return
		}
		lookups.Go(func() {
			defer func() { <-slots }()
			t.lookUpServer(ctx, host, servers)
		})
	}
	lookups.Wait()
}

func (t *addressTurns) lookUpServer(ctx context.Context, host string, servers []*turnServer) {
	first := servers[0].first
	if given, ok := t.names.given(host); ok {
		if first == nil && (given.second || isLocalAddress(given.ips[0])) {
			t.note(servers, func(server *turnServer) { server.done = true })
			return
		}
		if first == nil {
			first = given.ips[0]
		}
	}
	if first == nil {
		return // its dials ask the second resolver themselves
	}
	answer, err := t.names.askSecondResolver(ctx, host, t.dns)
	t.note(servers, func(server *turnServer) {
		switch {
		case err == nil:
			same := slices.ContainsFunc(answer.ips, first.Equal)
			if server.done = same || isLocalAddress(answer.ips[0]); !server.done {
				server.first, server.second = first, answer.ips[0]
			}
		case errors.Is(err, errNameRefused), errors.Is(err, errNoSecondResolver):
			server.done = true
		default:
			server.ask = time.Now().Add(nameWait(server.missed, longestNameWait))
			server.missed++
		}
	})
}

func (t *addressTurns) note(servers []*turnServer, change func(*turnServer)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, server := range servers {
		change(server)
	}
}

// networkChanged lets a question that got no answer be asked again at once. It is
// no turn.
func (t *addressTurns) networkChanged() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, server := range t.servers {
		server.missed, server.ask = 0, time.Time{}
	}
}

// settle keeps the address in use until the session ends.
func (t *addressTurns) settle() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.settled = true
}
