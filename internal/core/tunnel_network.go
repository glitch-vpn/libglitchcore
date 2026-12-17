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
// the change of the default one.
type outsideNetwork struct {
	interfaces *control.DefaultInterfaceFinder
	updates    tun.NetworkUpdateMonitor
	monitor    tun.DefaultInterfaceMonitor
	changed    atomic.Pointer[func()]
}

func followOutsideNetwork() (*outsideNetwork, error) {
	updates, err := tun.NewNetworkUpdateMonitor(logger.NOP())
	if err != nil {
		return nil, err
	}
	n := &outsideNetwork{interfaces: control.NewDefaultInterfaceFinder(), updates: updates}
	n.monitor, err = tun.NewDefaultInterfaceMonitor(updates, logger.NOP(), tun.DefaultInterfaceMonitorOptions{InterfaceFinder: n.interfaces})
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
	if changed := n.changed.Load(); changed != nil {
		(*changed)()
	}
}

// onChange has the session told of the next changes of the default interface.
func (n *outsideNetwork) onChange(changed func()) { n.changed.Store(&changed) }

func (n *outsideNetwork) close() {
	_ = n.monitor.Close()
	_ = n.updates.Close()
}
