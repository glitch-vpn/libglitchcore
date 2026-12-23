//go:build !no_mihomo

package core

import (
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/conninspect"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// noteRoutes has every rule of cfg leave its match on the flow while the
// inspector records: mihomo tells an outbound neither the rule nor, where the
// hosts table or a mapping gave the address, the name.
func noteRoutes(cfg *mihomoCfg.Config) {
	for i, rule := range cfg.Rules {
		cfg.Rules[i] = notedRule{rule}
	}
}

type notedRule struct{ C.Rule }

func (r notedRule) Match(m *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	matched, outbound := r.Rule.Match(m, helper)
	if !matched {
		return false, outbound
	}
	if recording := connInspectEnabled.recording(); recording != 0 {
		// mihomo reads RawDstAddr nowhere, and a copy of the metadata keeps it.
		m.RawDstAddr = &mihomoRoute{flow: m, rule: r.Rule, recording: recording}
	}
	return true, outbound
}

// mihomoRoute is the last rule that took a flow, with the flow as mihomo's
// tunnel knows it.
type mihomoRoute struct {
	net.Addr
	flow      *C.Metadata
	rule      C.Rule
	recording uint64
}

func routeOf(m *C.Metadata) *mihomoRoute {
	route, _ := m.RawDstAddr.(*mihomoRoute)
	return route
}

// report records a flow that went out along the route, once. A nil route is a
// flow no rule took while the inspector recorded.
func (r *mihomoRoute) report(s *engineSession, chain C.Chain) {
	if r != nil && r.rule != nil {
		s.queueConn(mihomoConnRecord(r.flow, chain, r.rule.RuleType().String(), r.rule.Payload()), r.recording)
		r.forget()
	}
}

// forget lets the rule go: a flow can outlive the config, whose lists the rule
// holds.
func (r *mihomoRoute) forget() {
	if r != nil {
		r.flow, r.rule = nil, nil
	}
}

// RemoteDestination is asked for once, by the tracker mihomo makes as it takes
// a dialed flow over: every group has added its name to the chain by then, and
// a dial that failed never comes this far.
func (c *mihomoTCPFlow) RemoteDestination() string {
	c.route.report(c.outbound.run.session, c.Chains())
	return c.Conn.RemoteDestination()
}

func (c *mihomoUDPFlow) RemoteDestination() string {
	c.route.report(c.outbound.run.session, c.Chains())
	return c.PacketConn.RemoteDestination()
}

// mihomoHop marks a dial to a later server of a chain, through the ones before
// it: part of a connection already recorded, and it names the server.
type mihomoHop struct{ net.Addr }

// reportOwn records a dial of mihomo's own that a rule refused; its tracker is
// gone before the poll. The core's rules name REJECT directly, never through a
// group, so the chain is whole. A dial no rule and no DNS exit sent here is a
// chain's.
func (o *followedOutbound) reportOwn(metadata *C.Metadata, chain C.Chain) {
	if metadata.RawDstAddr == nil && metadata.SpecialProxy == "" {
		metadata.RawDstAddr = mihomoHop{}
	}
	if mihomoRejected(chain) {
		routeOf(metadata).report(o.run.session, chain)
	}
	routeOf(metadata).forget()
}

// mihomoConnQuit is guarded by mihomoConfigMu.
var mihomoConnQuit chan struct{}

// startMihomoConnInspector polls mihomo's trackers for the dials mihomo makes
// for itself, its DNS client's among them, that stay open; a client's flow
// reports itself. One opened before the session or the recording began is not
// the recording's.
func startMihomoConnInspector(s *engineSession, began time.Time) {
	stopMihomoConnInspector()
	quit := make(chan struct{})
	mihomoConnQuit = quit
	go func() {
		seen := map[[16]byte]struct{}{}
		ticker := time.NewTicker(700 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-quit:
				return
			case <-ticker.C:
				recording := connInspectEnabled.recording()
				if recording == 0 {
					continue
				}
				current := map[[16]byte]struct{}{}
				statistic.DefaultManager.Range(func(t statistic.Tracker) bool {
					info := t.Info()
					if !ofNoUser(info.Metadata) || mihomoRejected(info.Chain) || dialsHop(info) ||
						!info.Start.After(began) || !info.Start.After(connInspectEnabled.began()) {
						return true
					}
					current[info.UUID] = struct{}{}
					if _, ok := seen[info.UUID]; !ok {
						s.queueConn(mihomoConnRecord(info.Metadata, info.Chain, info.Rule, info.RulePayload), recording)
					}
					return true
				})
				seen = current
			}
		}
	}()
}

// dialsHop leaves a DNS dial a rule routed while nothing was recorded.
func dialsHop(info *statistic.TrackerInfo) bool {
	_, hop := info.Metadata.RawDstAddr.(mihomoHop)
	return hop && info.Rule == ""
}

func stopMihomoConnInspector() {
	if mihomoConnQuit != nil {
		close(mihomoConnQuit)
		mihomoConnQuit = nil
	}
}

func mihomoConnRecord(m *C.Metadata, chain C.Chain, rule, payload string) conninspect.Record {
	src := ""
	if m.SrcIP.IsValid() { // mihomo's own dials have no source
		src = m.SourceAddress()
	}
	host := m.Host
	if host == "" && m.DstIP.IsValid() {
		host = m.DstIP.String()
	}
	inbound := m.InName
	if inbound == "" {
		inbound = m.Type.String()
	}
	status := "accepted"
	if mihomoRejected(chain) {
		status = "rejected"
	}
	return conninspect.Record{
		Engine:   "mihomo",
		Src:      src,
		Status:   status,
		Network:  m.NetWork.String(),
		Host:     host,
		Port:     strconv.Itoa(int(m.DstPort)),
		Inbound:  inbound,
		Outbound: chain.String(),
		Rule:     strings.TrimSpace(rule + " " + payload),
	}
}

// A chain lists the outbound first and the groups that picked it after.
func mihomoRejected(chain C.Chain) bool {
	return len(chain) > 0 && (chain[0] == "REJECT" || chain[0] == "REJECT-DROP")
}
