//go:build !no_mihomo

package pinger

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/mierulink"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
)

func openMihomoDialer(ctx context.Context, link string, settings SessionSettings, _ bool) (dialFunc, func(), error) {
	proxy, err := openMihomoProxy(ctx, link, settings)
	if errors.Is(err, mihomoconfig.ErrEchLookup) {
		// Its config list would be asked for of public resolvers.
		return nil, nil, ErrNotMeasured
	}
	if err != nil {
		return nil, nil, err
	}

	dial := func(dialCtx context.Context, _, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", portStr, err)
		}
		// Host, not a pre-resolved IP: the proxy sends it to its server, or a
		// WireGuard one looks it up inside its tunnel.
		md := &C.Metadata{NetWork: C.TCP, Host: host, DstPort: uint16(port)}
		return proxy.DialContext(dialCtx, md)
	}
	return dial, func() { _ = proxy.Close() }, nil
}

func openMihomoProxy(ctx context.Context, link string, settings SessionSettings) (C.Proxy, error) {
	if settings.Way == nil {
		return mihomoconfig.OpenProxy(link, settings.Fingerprint)
	}
	way := settings.Way.forLink()
	return mihomoconfig.OpenProxyBy(link, settings.Fingerprint, mihomoWayOut{way}, func(host string) (netip.Addr, error) {
		address, _, err := way.server(ctx, host)
		return address, err
	})
}

// mihomoWayOut opens the sockets of one link the way its Way says.
type mihomoWayOut struct{ *serverWay }

func (d mihomoWayOut) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	server, interfaceName, err := d.server(ctx, host)
	if err != nil {
		return nil, err
	}
	address = net.JoinHostPort(server.String(), port)
	if interfaceName == "" {
		// Mihomo's dialer would bind it to the interface of the session's.
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	return dialer.DialContext(ctx, network, address, dialer.WithInterface(interfaceName))
}

func (d mihomoWayOut) ListenPacket(ctx context.Context, network, address string, server netip.AddrPort) (net.PacketConn, error) {
	interfaceName, err := d.Interface(server.Addr().Unmap())
	if err != nil {
		return nil, err
	}
	if interfaceName == "" {
		return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
	}
	return dialer.ListenPacket(ctx, network, address, server, dialer.WithInterface(interfaceName))
}

func init() {
	setFallbackLinkEngine(linkEngine{
		engine: "mihomo",
		match: func(trimmed, lower string) bool {
			return strings.HasPrefix(lower, "vless://") ||
				strings.HasPrefix(lower, "vmess://") ||
				strings.HasPrefix(lower, "ss://") ||
				strings.HasPrefix(lower, "trojan://") ||
				mierulink.IsLink(trimmed) ||
				strings.HasPrefix(lower, "hysteria2://") ||
				strings.HasPrefix(lower, "hy2://") ||
				strings.HasPrefix(lower, "tuic://") ||
				strings.HasPrefix(lower, "anytls://") ||
				documentlink.Scheme(trimmed) == documentlink.Mihomo ||
				proxylink.Protocol(trimmed) == proxylink.Socks ||
				awgconfig.IsLink(trimmed)
		},
		open: openMihomoDialer,
	})
}
