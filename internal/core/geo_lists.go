package core

import (
	"slices"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// readGeoList reads one list of the geo files as an engine does, and says why
// the engine cannot.
type readGeoList func(kind routing.MatchKind, value string) error

// leaveOutGeoLists takes out of the session's rules the geo lists its engine
// cannot read, which would fail the whole config: a missing file, a list the
// file lacks or one with an entry the engine refuses. The session starts
// without those rules and names the lists in leftOut. Called as the engine is
// built, on every start, change and rollback; the caller holds coreMutex.
func (s *engineSession) leaveOutGeoLists(read readGeoList) {
	rules, leftOut := s.opts.routing.WithoutGeoLists(func(kind routing.MatchKind, value string) bool {
		err := read(kind, value)
		if err != nil {
			logfmt.Warnf("[%s] %s cannot be read, its rules are left out: %v", engineDisplayName(s.engine), routing.GeoListName(kind, value), err)
		}
		return err == nil
	})
	s.opts.routing = rules
	s.leftOut = slices.Concat(s.leftOut, leftOut)
}

// leftOutGeoLists are the running session's, never nil: a client reads an
// absent field as a core that does not say. The caller holds turn.
func (x *CoreController) leftOutGeoLists() []string {
	if s := x.current.Load(); s != nil && len(s.leftOut) > 0 {
		return s.leftOut
	}
	return []string{}
}
