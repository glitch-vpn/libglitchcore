//go:build !no_xray && !with_tun2socks

package core

var (
	_ changingEngine = xrayEngine{}
	_ tunnelRun      = (*xrayRun)(nil)
)

func (xrayEngine) startOnTunnel(_ *CoreController, s *engineSession) (engineRun, error) {
	res, err := s.buildXray()
	if err != nil {
		return nil, err
	}
	run, err := s.startXray(res, true)
	if err != nil {
		return nil, err
	}
	if err := run.buildFlows(); err != nil {
		run.closeAndWait()
		return nil, err
	}
	return run, nil
}

func (r *xrayRun) feed() sessionFlows { return r.flows }
