//go:build !no_mihomo && !with_tun2socks

package core

var (
	_ changingEngine = mihomoEngine{}
	_ tunnelRun      = (*mihomoRun)(nil)
)

func (mihomoEngine) startOnTunnel(x *CoreController, s *engineSession) (engineRun, error) {
	run, err := s.buildMihomoForTunnel(x.tunnel)
	if err != nil {
		return nil, err
	}
	run.begin(x.tunnel)
	return run, nil
}

func (s *engineSession) buildMihomoForTunnel(t *tunnel) (*mihomoRun, error) {
	run := newMihomoRun(s)
	run.inbound = mihomoTunnelInbound(&s.opts.dns, t.outside != nil)
	if t.outside == nil {
		seedMihomoSystemDNS(plainDNSServers(s.opts.dns))
	}
	if err := run.build(); err != nil {
		run.close()
		return nil, err
	}
	return run, nil
}

func (r *mihomoRun) feed() sessionFlows { return r.tunFlows }
