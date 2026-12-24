//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"log"
	"sync/atomic"

	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/control"
	"github.com/metacubex/sing/common/logger"
)

// outsideNetwork follows the machine's network beside a tunnel the core routes
// itself: the interface a socket of the core's own leaves by (interfaceTo), and
// what an engine has to be told of (networkWatcher).
type outsideNetwork struct {
	interfaces *control.DefaultInterfaceFinder
	updates    tun.NetworkUpdateMonitor
	monitor    tun.DefaultInterfaceMonitor
	watcher    atomic.Pointer[networkWatcher]
	controller *CoreController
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

func followOutsideNetwork(x *CoreController) (*outsideNetwork, error) {
	updates, err := tun.NewNetworkUpdateMonitor(logger.NOP())
	if err != nil {
		return nil, err
	}
	n := &outsideNetwork{controller: x, interfaces: control.NewDefaultInterfaceFinder(), updates: updates}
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
	if s := n.controller.current.Load(); s != nil {
		s.names.forget()
	}
	if current == nil {
		log.Println("[tun] no default interface")
	} else {
		log.Printf("[tun] default interface: %s", current.Name)
	}
	if watcher := n.watcher.Load(); watcher != nil {
		watcher.defaultMoved()
	}
}

// tell has watcher told of the changes from here on, in place of the one before
// it; nil has nobody told.
func (n *outsideNetwork) tell(watcher *networkWatcher) { n.watcher.Store(watcher) }

func (n *outsideNetwork) close() {
	_ = n.monitor.Close()
	_ = n.updates.Close()
}
