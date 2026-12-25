package pinger

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// ErrNotMeasured is the result of a link that was not measured, which says
// nothing about its server. A run canceled with it as the cause has it for every
// link it was measuring.
var ErrNotMeasured = errors.New("not_measured")

// Way is how the sockets that dial a server leave a machine whose own routes
// lead into a session's tunnel. An ErrNotMeasured from it is about the machine,
// not about the server.
type Way struct {
	// Lookup gives the addresses of a server, the one to dial first.
	Lookup func(ctx context.Context, host string) ([]net.IP, error)
	// Interface is the one a socket to address is bound to, "" for none.
	Interface func(address netip.Addr) (string, error)
	// InUse reports a link that would take its server's answers away from the
	// session, whose key it has.
	InUse func(link string) bool
}

// serverWay is a Way for one opening of a link, which looks each name up once.
type serverWay struct {
	*Way
	mu    sync.Mutex
	known map[string]netip.Addr
}

func (w *Way) forLink() *serverWay {
	return &serverWay{Way: w, known: map[string]netip.Addr{}}
}

func (w *serverWay) address(ctx context.Context, host string) (netip.Addr, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap(), nil
	}
	if strings.EqualFold(host, "localhost") {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1}), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if address, ok := w.known[host]; ok {
		return address, nil
	}
	ips, err := w.Lookup(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if address, ok := netip.AddrFromSlice(ip); ok {
			w.known[host] = address.Unmap()
			return address.Unmap(), nil
		}
	}
	return netip.Addr{}, errors.New("the server's name has no address")
}

// server is where to dial host and the interface to bind the socket to.
func (w *serverWay) server(ctx context.Context, host string) (netip.Addr, string, error) {
	address, err := w.address(ctx, host)
	if err != nil {
		return address, "", err
	}
	name, err := w.Interface(address)
	return address, name, err
}
