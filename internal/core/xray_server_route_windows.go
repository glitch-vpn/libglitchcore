//go:build !no_xray

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"

	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

var xrayServerRoute, xrayDirectRoute xraydialer.SocketRoute = serverRoute, directRoute

// serverRoute takes a server's socket round the tunnel, whose routes name
// no server: bound to the interface that leads to it now, and to an address the
// tunnel's own resolver had no part in. With no such interface the dial is
// refused, since unbound it would enter the tunnel it carries.
func serverRoute(ctx context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
	if server.Address.Family().IsDomain() {
		host := server.Address.Domain()
		if strings.EqualFold(host, "localhost") {
			return server, "", nil
		}
		if systemResolverIsTunneled() {
			ip, err := serverNames.address(ctx, host)
			if err != nil {
				return server, "", err
			}
			server.Address = xrayNet.IPAddress(ip)
		}
	} else if server.Address.IP().IsLoopback() {
		return server, "", nil
	}
	if server.Address.Family().IsIPv6() {
		serversOverIPv6.Store(true)
	}
	return directRoute(ctx, server)
}

// directRoute takes a direct flow's socket round the tunnel. A name left by
// the outbound, which resolves the ones it can, leaves by the default interface.
func directRoute(_ context.Context, destination xrayNet.Destination) (xrayNet.Destination, string, error) {
	var address netip.Addr
	if destination.Address.Family().IsIP() {
		address, _ = netip.AddrFromSlice(destination.Address.IP())
	}
	name, err := interfaceOutside(address)
	return destination, name, err
}

// serverNameLife is how long a looked-up address serves the dials to its name:
// some outbounds dial by name for every flow they carry.
const serverNameLife = time.Minute

// serverNameRest is how long a name a resolver answered with no address for is
// not asked for again: every flow and every retry dials it.
const serverNameRest = 5 * time.Second

type serverNameCache struct {
	mu      sync.Mutex
	entries map[string]serverNameEntry
	lookup  func(ctx context.Context, host string, record uint16) ([]net.IP, error)
}

type serverNameEntry struct {
	ips   []net.IP
	err   error // in place of ips
	until time.Time
}

var serverNames = serverNameCache{entries: map[string]serverNameEntry{}, lookup: lookupPhysical}

// address is the name's first IPv4 address, or its first IPv6 one when it has
// no other.
func (c *serverNameCache) address(ctx context.Context, host string) (net.IP, error) {
	c.mu.Lock()
	entry, ok := c.entries[host]
	c.mu.Unlock()
	if ok && time.Now().Before(entry.until) {
		return entry.first(ctx), entry.err
	}
	ips, err := c.lookup(ctx, host, dns.TypeA)
	if notFound := err; err != nil && !errors.Is(err, errResolverSilent) {
		ips, err = c.lookup(ctx, host, dns.TypeAAAA)
		if err != nil && !errors.Is(notFound, errNotInAnswer) {
			err = notFound // no IPv6 address alone is no denial of the name
		}
	}
	var found serverNameEntry
	switch {
	case err == nil:
		found = serverNameEntry{ips: ips, until: time.Now().Add(serverNameLife)}
	case ctx.Err() == nil && errors.Is(err, errNotInAnswer):
		found = serverNameEntry{err: err, until: time.Now().Add(serverNameRest)}
	default:
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if known := c.entries[host]; found.err != nil && known.ips != nil && time.Now().Before(known.until) {
		return known.first(ctx), nil // another dial found it meanwhile
	}
	c.entries[host] = found
	return found.first(ctx), found.err
}

func (e serverNameEntry) first(ctx context.Context) net.IP {
	if len(e.ips) == 0 {
		return nil
	}
	xraydialer.NoteAddresses(ctx, e.ips)
	return e.ips[0]
}
