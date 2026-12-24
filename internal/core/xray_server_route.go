//go:build !no_xray

package core

import (
	"context"
	"strings"

	xrayNet "github.com/xtls/xray-core/common/net"
)

// xrayServerRoute takes a server's socket round the tunnel, whose routes name no
// server, and to an address the tunnel's own resolver had no part in. A name the
// system's resolver knows is left to it, which tries every address of both
// families, unless a tunnel or the kill switch stands before it.
func (s *engineSession) xrayServerRoute(ctx context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
	if server.Address.Family().IsDomain() {
		host := server.Address.Domain()
		if strings.EqualFold(host, "localhost") {
			return server, "", nil
		}
		answer, err := s.names.xrayServer(ctx, host, s.opts.dns, &silentResolvers{})
		if err != nil {
			return server, "", err
		}
		if answer.second || systemResolverIsTunneled() {
			server.Address = xrayNet.IPAddress(answer.ips[0])
		}
	}
	if server.Address.Family().IsIP() && server.Address.IP().IsLoopback() {
		return server, "", nil
	}
	return xrayWayOut(ctx, server)
}
