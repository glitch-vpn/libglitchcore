//go:build !no_mihomo

package core

import (
	"context"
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

// mihomoProxyInbound is the proxy-mode listener of the running session,
// mihomoProxyClients its clients' connections and mihomoProxyUDPHold the UDP
// port of a listener that carries none, all held under mihomoConfigMu.
var (
	mihomoProxyInbound C.InboundListener
	mihomoProxyClients *proxyClients
	mihomoProxyUDPHold net.PacketConn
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
//
// mihomo answers a SOCKS5 UDP ASSOCIATE with success and this port even where
// the listener carries no UDP. The session then holds the UDP port itself, so
// that no other program receives what a client sends there. Nothing reads the
// socket: the system drops what its buffer does not take.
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
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	bindFailure := func(err error) error {
		if loopbackport.AddressInUse(err) {
			return &portInUseError{address: address}
		}
		return fmt.Errorf("[mihomo] proxy listener on %s: %w", address, err)
	}
	var udpHold net.PacketConn
	if !options.UDP {
		var err error
		if udpHold, err = sockets.ListenPacket(context.Background(), "udp", address); err != nil {
			return bindFailure(err)
		}
	}
	clients := newProxyClients()
	options.ListenConfigForAPI = &proxyListenConfig{inner: sockets, clients: clients}
	if err := listener.Listen(proxyTunnel{Tunnel: mihomoTunnel.Tunnel, clients: clients}); err != nil {
		_ = listener.Close()
		clients.closeAll()
		if udpHold != nil {
			_ = udpHold.Close()
		}
		return bindFailure(err)
	}
	mihomoProxyInbound, mihomoProxyClients, mihomoProxyUDPHold = listener, clients, udpHold
	return nil
}

// closeProxyInbound releases the session's proxy-mode listener and ends its
// clients' connections, so that none is served once the session is over. The
// caller holds mihomoConfigMu.
func closeProxyInbound() {
	if mihomoProxyInbound != nil {
		_ = mihomoProxyInbound.Close()
		mihomoProxyClients.closeAll()
		if mihomoProxyUDPHold != nil {
			_ = mihomoProxyUDPHold.Close()
		}
		mihomoProxyInbound, mihomoProxyClients, mihomoProxyUDPHold = nil, nil, nil
	}
}
