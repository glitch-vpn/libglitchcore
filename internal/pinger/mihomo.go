//go:build !no_mihomo

package pinger

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	C "github.com/metacubex/mihomo/constant"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/mierulink"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
)

func openMihomoDialer(_ context.Context, link string, settings SessionSettings, _ bool) (dialFunc, func(), error) {
	proxy, err := mihomoconfig.OpenProxy(link, settings.Fingerprint)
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
