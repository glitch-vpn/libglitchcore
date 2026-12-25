package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/miekg/dns"
)

const fetchPassSupported = trafficBlockSupported && !buildModeService

const (
	fetchPassLimit       = 2 * time.Minute
	fetchPassPipeLimit   = 2 * time.Second
	fetchPassAnswerLimit = 12 * time.Second

	// fetchPassDialLimit holds two lookups and three addresses, so that a silent
	// resolver and silent A addresses leave one AAAA address its whole time.
	fetchPassDialLimit    = 9 * time.Second
	fetchPassLookupLimit  = 1500 * time.Millisecond
	fetchPassAddressLimit = 2 * time.Second
	fetchPassAddresses    = 2 // tried of each family
)

// fetchPass is one TCP connection to a public host that the service opens past
// its own traffic block for a program that asked. It has no state beside its
// command pipe and ends with it. The service sees no request in it: that the
// connection carries one download, which the user allowed, is the client's word.
type fetchPass struct {
	fetchPassTarget
	ctx context.Context
	end context.CancelFunc
}

// currentFetchPass is the only one. It stands here from before its admission is
// checked until its sockets are closed.
var currentFetchPass atomic.Pointer[fetchPass]

// endFetchPass takes no lock: a suspend and the service's stop may not wait for
// a filter transaction.
func endFetchPass() {
	if pass := currentFetchPass.Load(); pass != nil {
		pass.end()
	}
}

type fetchPassTarget struct {
	Host string `json:"host"`
	Port uint16 `json:"port"`
	// Servers are the DNS servers the user or a profile chose. Without the field
	// nobody says whether one is, and only the machine's own are asked. The
	// first eight count: the service sends a question to each.
	Servers []string `json:"servers,omitzero"`
}

// The error never quotes the request, which names the host.
var errFetchPassRequest = errors.New("the request needs a host and a port")

func readFetchPassTarget(request []byte) (fetchPassTarget, error) {
	var target fetchPassTarget
	if json.Unmarshal(request, &target) != nil || target.Host == "" || len(target.Host) > 253 || target.Port == 0 {
		return fetchPassTarget{}, errFetchPassRequest
	}
	target.Servers = target.Servers[:min(len(target.Servers), 8)]
	return target, nil
}

// OpenFetchPassJSON opens the listener for one pass. The service is asked once
// a client has logged in there.
func OpenFetchPassJSON(request []byte) ([]byte, error) {
	if !fetchPassSupported {
		return nil, owntraffic.Unsupported
	}
	target, err := readFetchPassTarget(request)
	if err != nil {
		return nil, err
	}
	if !useServiceIPC {
		return nil, owntraffic.Unavailable
	}
	dial, err := serviceFetchPass(target)
	if err != nil {
		return nil, err
	}
	listener, err := linkrelay.OpenSingleUse(target.Host, target.Port, dial)
	if err != nil {
		return nil, err
	}
	return json.Marshal(listener)
}

// fetchPassNetwork is the machine's network outside the tunnel. A family is
// named by its record, dns.TypeA or dns.TypeAAAA.
type fetchPassNetwork struct {
	lookup func(ctx context.Context, host string, record uint16) ([]net.IP, error)
	// second gives an address where lookup has none, nil for nobody to ask.
	second func(ctx context.Context, host string) (net.IP, error)
	// connector dials bound to the family's physical default adapter, and fails
	// where the family has none. An unbound socket would open inside a dead
	// tunnel.
	connector func(record uint16) (func(context.Context, netip.AddrPort) (net.Conn, error), error)
}

// dial tries the host's IPv4 addresses, then its IPv6 ones. Its error is an
// owntraffic.Failure.
func (n fetchPassNetwork) dial(caller context.Context, host string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(caller, fetchPassDialLimit)
	defer cancel()
	records := []uint16{dns.TypeA, dns.TypeAAAA}
	literal, err := netip.ParseAddr(host)
	isLiteral := err == nil
	if isLiteral {
		literal = literal.Unmap()
		records = records[:1]
		if literal.Is6() {
			records = []uint16{dns.TypeAAAA}
		}
	}

	var hasNetwork, found, refused, tried bool
	for _, record := range records {
		connect, err := n.connector(record)
		if err != nil {
			continue
		}
		hasNetwork = true
		addresses := []netip.Addr{literal}
		if !isLiteral {
			addresses = n.addresses(ctx, host, record)
		}
		found = found || slices.ContainsFunc(addresses, func(address netip.Addr) bool { return !leadsNowhere(address.AsSlice()) })
		allowed := slices.Clone(addresses)
		allowed = slices.DeleteFunc(allowed, func(address netip.Addr) bool {
			return address.Is4() != (record == dns.TypeA) || !owntraffic.AllowedAddress(address, false)
		})
		refused = refused || len(allowed) < len(addresses)
		for _, address := range allowed[:min(len(allowed), fetchPassAddresses)] {
			tried = true
			if conn, err := connectWithin(ctx, connect, netip.AddrPortFrom(address, port)); err == nil {
				return conn, nil
			}
		}
	}
	if hasNetwork && !found && n.second != nil {
		if ip, err := n.second(ctx, host); err == nil {
			return fetchPassNetwork{connector: n.connector}.dial(ctx, ip.String(), port)
		}
	}
	switch {
	case caller.Err() != nil:
		return nil, owntraffic.Stale
	case !hasNetwork:
		return nil, owntraffic.Offline
	case refused && !tried:
		return nil, owntraffic.AddressRejected
	}
	return nil, owntraffic.Destination
}

func (n fetchPassNetwork) addresses(ctx context.Context, host string, record uint16) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, fetchPassLookupLimit)
	defer cancel()
	answers, err := n.lookup(ctx, host, record)
	if err != nil {
		return nil
	}
	var addresses []netip.Addr
	for _, answer := range answers {
		if address, ok := netip.AddrFromSlice(answer); ok {
			addresses = append(addresses, address.Unmap())
		}
	}
	return addresses
}

func connectWithin(ctx context.Context, connect func(context.Context, netip.AddrPort) (net.Conn, error), address netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchPassAddressLimit)
	defer cancel()
	return connect(ctx, address)
}
