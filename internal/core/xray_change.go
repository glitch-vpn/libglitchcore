//go:build !no_xray && !with_tun2socks

package core

var (
	_ changingEngine = xrayEngine{}
	_ tunnelRun      = (*xrayRun)(nil)
)

func (xrayEngine) prepare(_ *CoreController, s *engineSession) (engineRun, error) {
	res, err := s.buildXray()
	if err != nil {
		return nil, err
	}
	run, err := s.startXray(res)
	if err != nil {
		return nil, err
	}
	if err := run.buildFlows(); err != nil {
		run.close()
		return nil, err
	}
	return run, nil
}

// begin has nothing to do: the instance runs since prepare.
func (*xrayRun) begin(*tunnel) {}

func (r *xrayRun) feed() sessionFlows { return r.flows }

func (r *xrayRun) emptied() <-chan struct{} { return r.flows.flows.emptied() }

func (*xrayRun) sharesPeer(*engineSession) bool { return false }
