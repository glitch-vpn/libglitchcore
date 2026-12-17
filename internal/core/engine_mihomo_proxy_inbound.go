//go:build !no_mihomo

package core

import (
	"fmt"
	"net"
	"strconv"
	"syscall"

	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	mihomoAdapterInbound "github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/keepalive"
	"github.com/metacubex/mihomo/component/mptcp"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	mihomoInbound "github.com/metacubex/mihomo/listener/inbound"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
)

// mihomoProxyInbound is the proxy-mode listener of the running session, and
// mihomoProxyClients its clients' connections, both held under mihomoConfigMu.
var (
	mihomoProxyInbound C.InboundListener
	mihomoProxyClients *proxyClients
)

// mihomoProxyListenControl is a platform's hook on the proxy listener's sockets.
var mihomoProxyListenControl func(network, address string, c syscall.RawConn) error

// detachProxyInbound takes the proxy-mode listener out of cfg, so that applying
// cfg does not bind it: the executor logs a failed bind and goes on, with the
// session reading Connected over a port another program holds. The core binds
// it with listenProxyInbound and gets the bind's own error from the same call
// that took the port, so no program can slip in between a check and the bind.
func detachProxyInbound(cfg *mihomoCfg.Config) C.InboundListener {
	listener, ok := cfg.Listeners[mihomoconfig.ProxyInName]
	if !ok {
		return nil
	}
	delete(cfg.Listeners, mihomoconfig.ProxyInName)
	return listener
}

// listenProxyInbound binds listener on 127.0.0.1:port and keeps it for the
// session, with every connection it accepts. A port another socket holds is a
// portInUseError, and nothing stays bound. The caller holds mihomoConfigMu.
func listenProxyInbound(listener C.InboundListener, port int) error {
	options, ok := listener.Config().(*mihomoInbound.MixedOption)
	if !ok {
		return fmt.Errorf("[mihomo] unexpected proxy listener config %T", listener.Config())
	}
	var sockets C.InboundListenConfig = mihomoAdapterInbound.NewListenConfig()
	if mihomoProxyListenControl != nil {
		lc := &net.ListenConfig{Control: mihomoProxyListenControl}
		keepalive.SetNetListenConfig(lc)
		mptcp.SetNetListenConfig(lc, mihomoAdapterInbound.MPTCP())
		sockets = lc
	}
	clients := newProxyClients()
	options.ListenConfigForAPI = &proxyListenConfig{inner: sockets, clients: clients}
	if err := listener.Listen(proxyTunnel{Tunnel: mihomoTunnel.Tunnel, clients: clients}); err != nil {
		_ = listener.Close()
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		if loopbackport.AddressInUse(err) {
			return &portInUseError{address: address}
		}
		return fmt.Errorf("[mihomo] proxy listener on %s: %w", address, err)
	}
	mihomoProxyInbound, mihomoProxyClients = listener, clients
	return nil
}

// closeProxyInbound releases the session's proxy-mode listener and ends its
// clients' connections, so that none is served once the session is over. The
// caller holds mihomoConfigMu.
func closeProxyInbound() {
	if mihomoProxyInbound != nil {
		_ = mihomoProxyInbound.Close()
		mihomoProxyClients.closeAll()
		mihomoProxyInbound, mihomoProxyClients = nil, nil
	}
}
