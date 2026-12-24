package core

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
)

// What the session knows about its exit's IPv6.
const (
	// exitIPv6Unknown: no echo is expected, or the exit is not one server, so
	// no IPv6 flow is judged.
	exitIPv6Unknown int32 = iota
	// exitIPv6Pending: the echo is yet to answer. It ends within
	// exitIPv6LinkWait of the exit being chosen, or exitIPv6PendingTimeout of
	// the echo first running, whatever happens.
	exitIPv6Pending
	exitIPv6Carried
	exitIPv6Absent
)

// How long a session drops IPv6 SYNs while its echo has not answered. Past
// either bound the exit is unknown, which admits, and a late echo still records
// its answer.
//
// The echo runs once the link is up, which on a tunnel with a slow handshake is
// long after the start, so the clock that matters starts when the echo can run:
// exitIPv6PendingTimeout is one echo round, retries included. A link that never
// comes up has no echo to wait for, and exitIPv6LinkWait ends the wait from the
// exit being chosen.
var (
	exitIPv6PendingTimeout = echoRoundBudget
	// exitIPv6LinkWait also bounds a tunnel that carries traffic while the probe
	// never succeeds, for instance a probe address the exit cannot reach: no
	// link-up comes, so no echo runs, and IPv6 is dropped for this long.
	exitIPv6LinkWait = time.Minute
)

// echoV6Outcome is how a round's IPv6 echo ended.
type echoV6Outcome uint8

const (
	// echoV6Carried: the echo reached its host, whatever the host said.
	echoV6Carried echoV6Outcome = iota
	// echoV6Unreachable: the echo failed on the way while the round's IPv4 echo
	// reached its host.
	echoV6Unreachable
	// echoV6Inconclusive: both echoes failed on the way, which says nothing about
	// a family.
	echoV6Inconclusive
	// echoV6Unresolved: the IPv6 echo had no host to dial in the round: every
	// host's name failed to resolve, and no request left.
	echoV6Unresolved
)

// tcpVerdict is what admitTCPFlow says to a TCP SYN; each TUN stack's fork has
// its own type for the same three answers.
type tcpVerdict uint8

const (
	tcpAdmit tcpVerdict = iota
	tcpReset
	tcpDrop
)

// The fake-ip pools of IPv6 addresses, both engines': a flow to one of them is
// for a name, and crosses the exit. mihomoconfig and xrayconfig hold a half each.
var (
	uniqueLocalPrefix = netip.MustParsePrefix("fc00::/7")
	fakeIPv6Pools     = netip.MustParsePrefix("fc00::/17")
)

// perExitSelection reports whether the selection names one exit at a time: a
// single server, or a group that moves to another server only when one fails
// or measures better. The other groups pick a server for each connection, so
// no echo speaks for the next flow.
func perExitSelection(sel *serverinfo.Selection) bool {
	if sel.Total <= 1 {
		return true
	}
	switch sel.Strategy {
	case "url-test", "fallback", "leastping":
		return true
	}
	return false
}

// settleExitIPv6Locked is the state a session's exit starts in: pending while
// an echo is to answer for it. The caller holds ipFetchMu.
func (s *engineSession) settleExitIPv6Locked(cfg ipResolveConfig) {
	if cfg.enabled && !cfg.skipV6 && !s.exitPerConnection.Load() {
		s.storeExitIPv6Locked(exitIPv6Pending)
		return
	}
	s.storeExitIPv6Locked(exitIPv6Unknown)
}

// storeExitIPv6Locked sets the state, and arms the deadline that ends a pending
// one. The caller holds ipFetchMu.
func (s *engineSession) storeExitIPv6Locked(state int32) {
	s.exitIPv6.Store(state)
	s.armExitIPv6DeadlineLocked(state == exitIPv6Pending, exitIPv6LinkWait)
}

// armExitIPv6DeadlineLocked replaces the deadline of a pending state, or just
// stops it when the state is no longer pending. The caller holds ipFetchMu.
func (s *engineSession) armExitIPv6DeadlineLocked(pending bool, after time.Duration) {
	if s.exitIPv6Deadline != nil {
		s.exitIPv6Deadline.Stop()
		s.exitIPv6Deadline = nil
	}
	if !pending {
		return
	}
	gen := s.ipGen.Load()
	s.exitIPv6Deadline = time.AfterFunc(after, func() {
		s.ipFetchMu.Lock()
		defer s.ipFetchMu.Unlock()
		if s.ipGen.Load() == gen && s.exitIPv6.Load() == exitIPv6Pending {
			s.storeExitIPv6Locked(exitIPv6Unknown)
		}
	})
}

// echoRoundStarting is called as a round of the generation gen begins. A round
// that runs with the link up and is yet to ask IPv6 can answer, so the exit is
// pending for it, with one round to end in, whatever the state a round that ran
// too early or a wait that ran out left. A round begun before the link is up is
// a guess made before its time and leaves the state alone, to be renewed when the
// link comes up.
func (s *engineSession) echoRoundStarting(gen int64) {
	s.ipFetchMu.Lock()
	defer s.ipFetchMu.Unlock()
	if s.ipGen.Load() != gen || s.linkState.Load() != int32(liveness.StateUp) || s.exitPerConnection.Load() {
		return
	}
	if cfg, _ := s.ipResolve.Load().(ipResolveConfig); !cfg.enabled || cfg.skipV6 {
		return
	}
	switch s.exitIPv6.Load() {
	case exitIPv6Unknown, exitIPv6Pending:
		s.exitIPv6.Store(exitIPv6Pending)
		s.armExitIPv6DeadlineLocked(true, exitIPv6PendingTimeout)
	}
}

// noteExitSelection follows the selection the session names. A different
// server, the first one a group names included, makes the exit's IPv6 unknown
// again and ends the echo round in flight, whose answer is the old exit's: a
// group's first echo may have gone through a server its health check has not
// confirmed. What was found out of the old server's cut goes with it.
func (s *engineSession) noteExitSelection(prev string, sel *serverinfo.Selection) {
	s.ipFetchMu.Lock()
	defer s.ipFetchMu.Unlock()
	s.exitPerConnection.Store(!perExitSelection(sel))
	if prev == "" {
		return
	}
	var before serverinfo.Selection
	if json.Unmarshal([]byte(prev), &before) != nil {
		return
	}
	cfg, _ := s.ipResolve.Load().(ipResolveConfig)
	switch {
	case s.exitPerConnection.Load():
		s.storeExitIPv6Locked(exitIPv6Unknown)
	case !reflect.DeepEqual(before.Selected, sel.Selected):
		s.cut.startOver()
		s.ipGen.Add(1)
		s.settleExitIPv6Locked(cfg)
	}
}

// echoFinishedV6 takes a finished round's IPv6 echo as the exit's answer; gen is
// the generation the round began in. An echo that reached its host, whatever
// the host said, shows an exit that carries IPv6. One that failed on the way
// shows one that does not, but only while the tunnel is up and the round's IPv4
// echo got through: a tunnel that carries nothing says nothing about a family.
// A round that cannot tell, with the link up, ends the wait, so the exit is
// unknown; with the link not up it says nothing, and the wait goes on to its
// bound for the round the link's recovery starts.
func (s *engineSession) echoFinishedV6(gen int64, outcome echoV6Outcome) {
	s.ipFetchMu.Lock()
	defer s.ipFetchMu.Unlock()
	if s.ipGen.Load() != gen || s.exitPerConnection.Load() {
		return
	}
	switch {
	case outcome == echoV6Carried:
		s.storeExitIPv6Locked(exitIPv6Carried)
	case outcome == echoV6Unreachable && s.linkState.Load() == int32(liveness.StateUp):
		s.storeExitIPv6Locked(exitIPv6Absent)
	case s.exitIPv6.Load() == exitIPv6Pending && s.linkState.Load() == int32(liveness.StateUp):
		s.storeExitIPv6Locked(exitIPv6Unknown)
	}
}

// knownIPv6State is the IPv6 half of the last echo while it still holds for the
// session's exit, so a later round asks for IPv4 only.
func (s *engineSession) knownIPv6State() *externalIPState {
	switch s.exitIPv6.Load() {
	case exitIPv6Carried, exitIPv6Absent:
	default:
		return nil
	}
	var st externalIPState
	stored, _ := s.ipStateJSON.Load().(string)
	if stored == "" || json.Unmarshal([]byte(stored), &st) != nil || (st.IPv6 == "" && st.IPv6Error == "") {
		return nil
	}
	return &st
}

var localCarriesIPv6 = systemCarriesIPv6

// admitTCPFlow is asked with a TCP SYN's destination before the TUN stack
// answers it; the current session judges it.
func (x *CoreController) admitTCPFlow(destination netip.AddrPort) tcpVerdict {
	if s := x.current.Load(); s != nil {
		return s.admitTCPFlow(destination)
	}
	return tcpAdmit
}

// admitTCPFlow resets a SYN when its direct or proxied route lacks IPv6 so
// the app can fall back to IPv4. A pending exit verdict drops the SYN so a
// retry can use the result of the echo.
func (s *engineSession) admitTCPFlow(destination netip.AddrPort) tcpVerdict {
	addr := destination.Addr()
	if !addr.Is6() || addr.Is4In6() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return tcpAdmit
	}
	cfg, _ := s.ipResolve.Load().(ipResolveConfig)
	parked := s.parkedTraffic.Load() != nil
	if (cfg.localNetworksDirect || parked && s.opts.routing.LocalNetworks) &&
		uniqueLocalPrefix.Contains(addr) && !fakeIPv6Pools.Contains(addr) {
		return tcpAdmit
	}
	if parked {
		return tcpDrop
	}
	if !cfg.skipV6 && addr.IsGlobalUnicast() && !fakeIPv6Pools.Contains(addr) && directIPv6Flow(cfg, destination) {
		if !uniqueLocalPrefix.Contains(addr) && !localCarriesIPv6(addr, cfg.directInterface) {
			return tcpReset
		}
		return tcpAdmit
	}
	switch s.exitIPv6.Load() {
	case exitIPv6Absent:
		return tcpReset
	case exitIPv6Pending:
		return tcpDrop
	}
	return tcpAdmit
}

func directIPv6Flow(cfg ipResolveConfig, destination netip.AddrPort) bool {
	if !cfg.hasRouting || cfg.processRouting {
		return false
	}
	if cfg.answerIsDirect != nil {
		if direct, known := cfg.answerIsDirect(destination); known {
			return direct
		}
	}
	for _, tier := range cfg.routing.Tiers {
		for _, e := range tier.Entries() {
			// A SYN has no name or process yet. Never guess past a GeoIP rule.
			if e.Kind == routing.KindGeoIP {
				return false
			}
			if e.Kind == routing.KindIPCIDR && cidrHolds(e.Value, destination.Addr()) {
				return e.Target == routing.TargetDirect
			}
		}
	}
	return cfg.routing.ResolvedMode() == routing.ModeDirectAll
}

func cidrHolds(value string, addr netip.Addr) bool {
	if p, err := netip.ParsePrefix(value); err == nil {
		return p.Contains(addr)
	}
	ip, err := netip.ParseAddr(value)
	return err == nil && ip == addr
}
