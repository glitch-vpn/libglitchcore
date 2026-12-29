package core

import "github.com/glitch-vpn/libglitchcore/internal/logfmt"

// endOlderConnections ends, once, the connections other programs opened before
// the tunnel stood and that would go through it now. lift, nil for none, ends
// what still holds a flow back. A test binary replaces it: the real one reaches
// every program of the computer.
var endOlderConnections = endOlderConnectionsOfSystem

// liftOlderFlows is the lift of the last act, nil for none. It may be called
// more than once. trafficBlockMu guards it.
var liftOlderFlows func()

func liftOlderFlowsLocked() {
	if liftOlderFlows != nil {
		liftOlderFlows()
		liftOlderFlows = nil
	}
}

// endOlderConnections is for a session whose tunnel has its routes. Windows
// leaves a connection on the adapter it was opened on, so it would go on past
// the VPN. A proxy session has no tunnel to put it in, and the switch ends such
// connections by itself. A failure costs the session nothing.
func (s *engineSession) endOlderConnections() {
	if s.opts.proxyPort > 0 {
		return
	}
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	// endOnTunnel marks the session over before it takes the lock to lift.
	if heldOn() || s.over.Load() {
		return
	}
	liftOlderFlowsLocked()
	lift, err := endOlderConnections()
	if err != nil {
		logfmt.Errorf("[older] connections opened before the VPN: %v", err)
	}
	liftOlderFlows = lift
}

// endOnTunnel ends the controller's current session and lets go what is held
// back for its tunnel. A session that ends when another is the current one, as
// an overtaken start does, leaves that alone.
func (s *engineSession) endOnTunnel() {
	s.end()
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	liftOlderFlowsLocked()
}
