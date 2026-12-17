//go:build !no_mihomo

package core

import (
	"net/netip"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/listener/sing_tun"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
)

// newMihomoFlows hands the tunnel's flows to mihomo as its own TUN listener
// would: every query for port 53 goes to its resolver, every other flow to its
// rules, sniffer and process lookup.
func newMihomoFlows() (sessionFlows, error) {
	handler, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    mihomoTunnel.Tunnel,
		Type:      C.TUN,
		Additions: []inbound.Addition{inbound.WithInName("DEFAULT-TUN"), inbound.WithSpecialRules("")},
	})
	if err != nil {
		return nil, err
	}
	return &sing_tun.ListenerHandler{
		ListenerHandler: handler,
		DnsAddrPorts:    []netip.AddrPort{netip.AddrPortFrom(netip.IPv4Unspecified(), 53)},
	}, nil
}

// tunnelResolvers are the addresses the tunnel gives the adapter for its DNS.
var tunnelResolvers = []string{tunnelPrefix4.Addr().Next().String(), tunnelPrefix6.Addr().Next().String()}

// dialMihomoBesideTunnel keeps mihomo's own sockets and system lookups out of
// the tunnel. It goes before the session's config, whose outbounds may dial as
// it is applied.
func dialMihomoBesideTunnel(t *tunnel) {
	resolver.AddSystemDnsBlacklist(tunnelResolvers...)
	if t.outside == nil {
		return
	}
	iface.FlushCache()
	dialer.DefaultInterfaceFinder.Store(mihomoWayOut{t.outside})
	t.outside.onChange(func() {
		iface.FlushCache()
		resolver.ResetConnection()
	})
}

func forgetMihomoTunnel() {
	dialer.DefaultInterfaceFinder.Store(nil)
	resolver.RemoveSystemDnsBlacklist(tunnelResolvers...)
}

// mihomoWayOut names the interface mihomo binds each of its sockets to.
type mihomoWayOut struct{ outside *outsideNetwork }

// FindInterfaceName answers with a name no interface has when there is no way
// out: unbound, the socket would enter the tunnel it carries.
func (w mihomoWayOut) FindInterfaceName(destination netip.Addr) string {
	if destination.IsLoopback() {
		return ""
	}
	name, err := w.outside.interfaceTo(destination)
	if err != nil {
		return "<none>"
	}
	return name
}
