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

type serverNameCache struct {
	mu      sync.Mutex
	entries map[string]serverNameEntry
	lookup  func(ctx context.Context, host string, record uint16) ([]net.IP, error)
}

type serverNameEntry struct {
	ip    net.IP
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
		return entry.ip, nil
	}
	ips, err := c.lookup(ctx, host, dns.TypeA)
	if err != nil && !errors.Is(err, errResolverSilent) {
		ips, err = c.lookup(ctx, host, dns.TypeAAAA)
	}
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[host] = serverNameEntry{ip: ips[0], until: time.Now().Add(serverNameLife)}
	return ips[0], nil
}
