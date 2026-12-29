//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"log"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"

	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/control"
	"github.com/metacubex/sing/common/logger"
)

// outsideNetwork follows the machine's network beside a tunnel the core routes
// itself: the interface a socket of the core's own leaves by (interfaceTo), what
// an engine has to be told of (networkWatcher), and the moves that the
// connections to a server do not outlive (moved).
type outsideNetwork struct {
	interfaces *control.DefaultInterfaceFinder
	updates    tun.NetworkUpdateMonitor
	monitor    tun.DefaultInterfaceMonitor
	watcher    atomic.Pointer[networkWatcher]
	moved      func()
	// Of the monitor's reports, which come one at a time.
	reported bool
	standing *control.Interface // nil with no way out
	standsOn []netip.Prefix
	sourceOn func(on *control.Interface, network, destination string) netip.Addr
}

// networkWatcher is told that the machine's interfaces changed in some way, and
// then, when that moved the default one, that it did.
type networkWatcher struct{ interfacesChanged, defaultMoved func() }

// announcingFinder is the monitor's list of the interfaces, which it reads anew
// at every change of the network.
type announcingFinder struct {
	*control.DefaultInterfaceFinder
	network *outsideNetwork
}

func (f announcingFinder) Update() error {
	if watcher := f.network.watcher.Load(); watcher != nil {
		watcher.interfacesChanged()
	}
	return f.DefaultInterfaceFinder.Update()
}

func followOutsideNetwork(moved func()) (*outsideNetwork, error) {
	updates, err := tun.NewNetworkUpdateMonitor(logger.NOP())
	if err != nil {
		return nil, err
	}
	n := &outsideNetwork{interfaces: control.NewDefaultInterfaceFinder(), updates: updates, moved: moved, sourceOn: sourceOn}
	n.monitor, err = tun.NewDefaultInterfaceMonitor(updates, logger.NOP(), tun.DefaultInterfaceMonitorOptions{InterfaceFinder: announcingFinder{n.interfaces, n}})
	if err != nil {
		return nil, err
	}
	n.monitor.RegisterCallback(n.defaultChanged)
	if err := updates.Start(); err != nil {
		return nil, err
	}
	if err := n.monitor.Start(); err != nil {
		_ = updates.Close()
		return nil, err
	}
	return n, nil
}

func (n *outsideNetwork) defaultChanged(current *control.Interface, _ int) {
	if current == nil {
		log.Println("[tun] no default interface")
	} else {
		log.Printf("[tun] default interface: %s", current.Name)
	}
	if watcher := n.watcher.Load(); watcher != nil {
		watcher.defaultMoved()
	}
	first, before, stoodOn := !n.reported, n.standing, n.standsOn
	n.reported, n.standing, n.standsOn = true, current, n.networksLeftFrom(current)
	if !first && current != nil && (before == nil || before.Index != current.Index || slices.ContainsFunc(stoodOn, func(had netip.Prefix) bool {
		return (had.Addr().Is4() || serversOverIPv6.Load()) && !slices.ContainsFunc(current.Addresses, func(has netip.Prefix) bool { return had.Contains(has.Addr()) })
	})) {
		n.moved()
	}
}

// networksLeftFrom is what the connections by on stand on: the IPv4 address its
// sockets leave from, and the network of the IPv6 one, whose temporary addresses
// Windows changes every day. Where the system names none, any may be the one.
func (n *outsideNetwork) networksLeftFrom(on *control.Interface) (networks []netip.Prefix) {
	if on == nil {
		return nil
	}
	for _, own := range on.Addresses {
		address, bits, network, anywhere := own.Addr(), 32, "udp4", "192.0.2.1:9"
		if address.Is6() {
			bits, network, anywhere = 64, "udp6", "[2001:db8::1]:9"
		}
		if source := n.sourceOn(on, network, anywhere); !source.IsValid() || source == address {
			networks = append(networks, netip.PrefixFrom(address, bits))
		}
	}
	return networks
}

// sourceOn is the address a socket bound to on leaves from. The datagram socket
// it asks with sends nothing.
func sourceOn(on *control.Interface, network, destination string) netip.Addr {
	dialer := net.Dialer{Control: control.BindToInterface(nil, on.Name, on.Index)}
	conn, err := dialer.Dial(network, destination)
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().WithZone("")
}

// tell has watcher told of the changes from here on, in place of the one before
// it; nil has nobody told.
func (n *outsideNetwork) tell(watcher *networkWatcher) { n.watcher.Store(watcher) }

func (n *outsideNetwork) close() {
	serversOverIPv6.Store(false)
	_ = n.monitor.Close()
	_ = n.updates.Close()
}
