package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

// measurePingsHere measures from this process, past a tunnel that stands or is
// about to. The next start ends it, and what it was measuring has no result.
func measurePingsHere(caller context.Context, req pinger.Request, onResult func(pinger.Result)) {
	ctx, end := context.WithCancel(caller)
	defer end()
	defer context.AfterFunc(untilNextStart.Load(), end)()
	req.Skips = usesTunnelKeys
	if systemResolverIsTunneled() || sessionStarts() {
		req.Way = wayOutside
	}
	measurePingLinks(ctx, req, nil, func(result pinger.Result) {
		if ctx.Err() == nil || caller.Err() != nil {
			onResult(result)
		}
	})
}

// usesTunnelKeys says that a link would greet its server with keys the session
// uses, or one that is starting may: the server would then answer the ping
// instead. Nil in a build with no engine for such links.
var usesTunnelKeys func(link string) bool

func sessionStarts() bool {
	ctl := globalController.Load()
	return ctl != nil && ctl.starts.any(func(engineStart) bool { return true })
}

// wayOutside leads a socket out by the physical adapter, to an address the
// device's own resolvers gave. A name they have no address for says nothing about
// its server: Windows, which would ask in the tunnel, knows ways to find it that
// are not theirs. Neither does a machine with no way out.
func wayOutside(ctx context.Context, host string) (address netip.Addr, adapter string, err error) {
	if address, err = netip.ParseAddr(host); err != nil {
		address, err = findOutside(ctx, host)
	}
	if address = address.Unmap(); err == nil && !address.IsLoopback() {
		adapter, err = adapterOutside(address)
	}
	if err != nil {
		err = pinger.ErrNotMeasured
	}
	return address, adapter, err
}

func findOutside(ctx context.Context, host string) (address netip.Addr, err error) {
	if strings.EqualFold(host, "localhost") {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1}), nil
	}
	ips, err := hostsFileAddresses(ctx, "ip", host)
	// Windows adds the network's suffix to a name without a dot, or asks the
	// neighbours for it. A resolver may answer falsely for the bare one.
	if err != nil && strings.Contains(strings.TrimSuffix(host, "."), ".") {
		ips, err = lookupServer(ctx, host, dns.TypeA)
		if err != nil && !errors.Is(err, errResolverSilent) {
			ips, err = lookupServer(ctx, host, dns.TypeAAAA)
		}
	}
	if err == nil {
		address, _ = netip.AddrFromSlice(ips[0])
	}
	return address, err
}

// Tests replace both. Go's own resolver reads the hosts file, and here asks nobody.
var adapterOutside = interfaceOutside
var hostsFileAddresses = (&net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
	return nil, errors.ErrUnsupported
}}).LookupIP
