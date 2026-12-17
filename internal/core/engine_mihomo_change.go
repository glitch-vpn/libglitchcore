//go:build !no_mihomo && !with_tun2socks

package core

import (
	"slices"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
)

var (
	_ changingEngine = mihomoEngine{}
	_ tunnelRun      = (*mihomoRun)(nil)
)

// prepare makes the config and leaves it unapplied: mihomo holds one for the
// process, and another session may run on it.
func (mihomoEngine) prepare(x *CoreController, s *engineSession) (engineRun, error) {
	run := newMihomoRun(s)
	run.inbound = mihomoTunnelInbound(&s.opts.dns, x.tunnel.outside != nil)
	if x.tunnel.outside == nil {
		seedMihomoSystemDNS(plainDNSServers(s.opts.dns))
	}
	if err := run.build(); err != nil {
		run.close()
		return nil, err
	}
	return run, nil
}

func (r *mihomoRun) feed() sessionFlows { return r.tunFlows }

func (r *mihomoRun) emptied() <-chan struct{} { return r.flows.emptied() }

// sharesPeer: a WireGuard server knows a device by its key alone and answers
// where the last packet came from, so two devices with one key take the answers
// from each other.
func (r *mihomoRun) sharesPeer(next *engineSession) bool {
	keys := mihomoconfig.DeviceKeys(r.session.links, r.session.opts.routing)
	return slices.ContainsFunc(mihomoconfig.DeviceKeys(next.links, next.opts.routing), func(key string) bool { return slices.Contains(keys, key) })
}
