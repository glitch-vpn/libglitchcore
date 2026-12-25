//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"net"
	"slices"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

type foundAddressesKey struct{}

// CollectAddresses has a SocketRoute leave in found every address it finds for a
// server's name, beside the one it dials.
func CollectAddresses(ctx context.Context, found *[]net.IP) context.Context {
	return context.WithValue(ctx, foundAddressesKey{}, found)
}

// NoteAddresses is the route's part of CollectAddresses.
func NoteAddresses(ctx context.Context, ips []net.IP) {
	if found, ok := ctx.Value(foundAddressesKey{}).(*[]net.IP); ok {
		*found = slices.Clone(ips)
	}
}

// systemAddresses is the lookup net.Dialer would do; tests replace it.
var systemAddresses = net.DefaultResolver.LookupIPAddr

// addressesOf are those the dial's route finds for the server, or the system
// where the route leaves the name to it.
func (dial instanceSocketDial) addressesOf(ctx context.Context, server xrayNet.Destination) ([]net.IPAddr, error) {
	if server.Address.Family().IsDomain() && dial.route != nil {
		var found []net.IP
		routed, _, err := dial.route(CollectAddresses(ctx, &found), server)
		if err != nil {
			return nil, err
		}
		if routed.Address.Family().IsIP() && len(found) != 0 {
			addresses := make([]net.IPAddr, len(found))
			for i, ip := range found {
				addresses[i].IP = ip
			}
			return addresses, nil
		}
		server = routed
	}
	if server.Address.Family().IsIP() {
		return []net.IPAddr{{IP: server.Address.IP()}}, nil
	}
	return systemAddresses(ctx, server.Address.Domain())
}

// privateDialLimit is net.Dialer's in Xray, for all the addresses together.
const privateDialLimit = 16 * time.Second

// openPrivate opens a socket at a private address of the server, IPv4 before
// IPv6. It tries them in turn, each by its own way out: a computer's name can
// also have the addresses of its virtual machines.
func (dial instanceSocketDial) openPrivate(ctx context.Context, system *internet.DefaultSystemDialer, src xrayNet.Address, server xrayNet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	addresses, err := dial.addressesOf(ctx, server)
	if err != nil {
		return nil, err
	}
	refusal := errors.New("the server's name has no address")
	addresses = slices.DeleteFunc(slices.Clone(addresses), func(address net.IPAddr) bool {
		err := xrayconfig.RequireVLESSSecurity(address.IP.String(), false)
		if err != nil {
			refusal = err
		}
		return err != nil
	})
	if len(addresses) == 0 {
		return nil, refusal
	}
	slices.SortStableFunc(addresses, func(a, b net.IPAddr) int { return len(b.IP.To4()) - len(a.IP.To4()) })

	var firstErr error
	end := time.Now().Add(privateDialLimit)
	for i, address := range addresses {
		at := dial
		server.Address = xrayNet.IPAddress(address.IP)
		if address.Zone != "" {
			// Xray's own address has no zone, which names the way out by itself.
			server.Address, at.route = xrayNet.DomainAddress("["+address.String()+"]"), nil
		}
		share := max(time.Until(end)/time.Duration(len(addresses)-i), 2*time.Second)
		dialing, cancel := context.WithTimeout(ctx, share)
		var conn net.Conn
		conn, err = at.openAt(dialing, system, src, server, proto.CloneOf(opts))
		cancel()
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, firstErr
}

// requirePrivatePeer judges a socket another dialer opened by name.
func requirePrivatePeer(peer net.Addr) error {
	host, _, err := net.SplitHostPort(peer.String())
	if err != nil {
		return err
	}
	return xrayconfig.RequireVLESSSecurity(host, false)
}
