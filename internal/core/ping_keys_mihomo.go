//go:build !no_mihomo

package core

import (
	"slices"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
)

func init() { tunnelKeyReaders = append(tunnelKeyReaders, mihomoconfig.TunnelKeys) }

func (r *mihomoRun) dialServer(link string) (dial tunnelDialFunc, release func()) {
	i := slices.Index(r.session.links, link)
	if i < 0 || i >= len(r.exit) {
		return nil, nil
	}
	return r.session.mihomoProbeDialTo(r.exit[i], r.inbound)
}
