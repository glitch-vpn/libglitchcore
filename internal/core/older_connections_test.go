package core

import (
	"errors"
	"testing"
)

// countOlderActs stands in for the system. Each act holds something back until
// it is lifted.
func countOlderActs(t *testing.T, failure error) (acts, lifts *int) {
	t.Helper()
	acts, lifts = new(int), new(int)
	previous := endOlderConnections
	endOlderConnections = func() (func(), error) {
		*acts++
		return func() { *lifts++ }, failure
	}
	t.Cleanup(func() { endOlderConnections = previous })
	return acts, lifts
}

func TestOlderConnectionsEndWithEachStartThatBringsTheTunnelUp(t *testing.T) {
	for _, row := range []struct {
		name    string
		start   func(x *CoreController, s *engineSession)
		proxy   int
		failure error
		acts    int
	}{
		{name: "up", acts: 1, start: func(x *CoreController, s *engineSession) { x.finishStart(s, nil) }},
		{name: "a step failed", acts: 1, failure: errors.New("refused"), start: func(x *CoreController, s *engineSession) { x.finishStart(s, nil) }},
		{name: "a proxy session", proxy: 1080, start: func(x *CoreController, s *engineSession) { x.finishStart(s, nil) }},
		{name: "a failed start", start: func(x *CoreController, s *engineSession) { x.finishStart(s, errors.New("no")) }},
		{name: "the session runs already", start: func(x *CoreController, s *engineSession) {
			x.finishStart(&engineSession{x: x, engine: s.engine, mark: s.mark}, nil)
		}},
		{name: "stopped during the start", start: func(x *CoreController, s *engineSession) {
			s.end()
			x.finishStart(s, nil)
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			acts, lifts := countOlderActs(t, row.failure)
			x := new(CoreController)
			t.Cleanup(x.closeCurrent)
			s := x.standIn("xray", 0)
			s.opts.proxyPort = row.proxy
			row.start(x, s)
			if *acts != row.acts || *lifts != 0 {
				t.Fatalf("%d acts and %d lifts, want %d and 0", *acts, *lifts, row.acts)
			}
			if up := s.connectedAtUnixMs.Load() != 0; row.acts > 0 && !up {
				t.Fatal("the session did not come up")
			}
			x.closeCurrent()
			if *lifts != row.acts {
				t.Fatalf("%d lifts after the end, want %d", *lifts, row.acts)
			}
		})
	}
}

// A change of session marks the old one over and keeps the tunnel. What is held
// back stays so until the session that took over ends.
func TestOlderFlowsAreHeldBackThroughAChange(t *testing.T) {
	_, lifts := countOlderActs(t, nil)
	x := new(CoreController)
	t.Cleanup(x.closeCurrent)
	s := x.standIn("xray", 0)
	x.finishStart(s, nil)
	s.setOver()
	x.standIn("xray", 0)
	s.end()
	if *lifts != 0 {
		t.Fatalf("%d lifts while the tunnel stands, want 0", *lifts)
	}
	x.endCurrentSession()
	x.closeCurrent()
	if *lifts != 1 {
		t.Fatalf("%d lifts after the end, want 1", *lifts)
	}
}
