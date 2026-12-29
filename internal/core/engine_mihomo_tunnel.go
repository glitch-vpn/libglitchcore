//go:build !no_mihomo

package core

import (
	"net/netip"
	"os"
	"strconv"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/listener/sing_tun"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
)

// mihomo's parser drops IPv6 from a config while no adapter has a global IPv6
// address, the tunnel's own included. A session on a machine with IPv4 alone
// would answer for a name's IPv6 address only from its first reset on, once its
// tunnel stands. With fake-ip the address stands for the name and leaves as
// one, so whether it is given is the session's setting alone, as on xray.
func init() { _ = os.Setenv("SKIP_SYSTEM_IPV6_CHECK", "true") }

// newMihomoFlows hands the tunnel's flows to mihomo as its own TUN listener
// would: every query for port 53 goes to its resolver, every other flow to its
// rules, sniffer and process lookup.
func newMihomoFlows(run *mihomoRun) sessionFlows {
	run.udp.prefix = "tun-" + strconv.FormatUint(mihomoUDPSequence.Add(1), 10) + "/"
	// Only an option of its mux, which a TUN has none of, makes it fail.
	handler, _ := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    mihomoDoor{Tunnel: mihomoTunnel.Tunnel, run: run},
		Type:      C.TUN,
		Additions: []inbound.Addition{inbound.WithInName("DEFAULT-TUN"), inbound.WithSpecialRules("")},
	})
	return &mihomoTunFlows{run: run, handler: &sing_tun.ListenerHandler{
		ListenerHandler: handler,
		DnsAddrPorts:    []netip.AddrPort{netip.AddrPortFrom(netip.IPv4Unspecified(), 53)},
	}}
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
	// mihomo keeps the interfaces it read for 20 s, and refuses to bind to one
	// that is not among them.
	t.outside.tell(&networkWatcher{interfacesChanged: iface.FlushCache, defaultMoved: resolver.ResetConnection})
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
	if destination.Is6() {
		serversOverIPv6.Store(true)
	}
	name, err := w.outside.interfaceTo(destination)
	if err != nil {
		return "<none>"
	}
	return name
}
