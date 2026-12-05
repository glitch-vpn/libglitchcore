package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

const ownTrafficOption = "ownTraffic"

type ownTrafficBroker struct {
	mu         sync.Mutex
	backend    owntraffic.Backend
	policy     owntraffic.Policy
	session    *owntraffic.Session
	state      owntraffic.Result
	stateOwner string
	pending    int
	scopes     map[string][sha256.Size]byte
	paths      map[string][2]string
}

var appTraffic ownTrafficBroker

// RegisterOwnTrafficBackend installs the transport owned by this process.
func RegisterOwnTrafficBackend(backend owntraffic.Backend) {
	appTraffic.mu.Lock()
	defer appTraffic.mu.Unlock()
	appTraffic.backend = backend
	appTraffic.invalidateLocked()
}

// InvalidateOwnTraffic retires addresses and leases on underlay or tunnel changes.
func InvalidateOwnTraffic() {
	appTraffic.mu.Lock()
	defer appTraffic.mu.Unlock()
	appTraffic.invalidateLocked()
}

func (b *ownTrafficBroker) invalidateLocked() {
	if b.session == nil {
		return
	}
	b.session.Close()
	b.session = owntraffic.NewSession()
	b.state = owntraffic.Result{Revision: b.policy.Revision, Generation: b.state.Generation + 1, Phase: owntraffic.Waiting}
	b.stateOwner = ""
	if b.policy.Kind == owntraffic.UnavailableWay {
		b.state = b.state.Failed(b.policy.Reason)
		b.stateOwner = b.policy.Scope
	}
	clear(b.paths)
	emitOwnTraffic(b.state)
}

func (b *ownTrafficBroker) supported() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.backend.Physical != nil && b.backend.Server != nil && b.backend.CandidateHost != nil
}

// CurrentOwnTraffic snapshots the installed policy for engine-managed lookups.
func CurrentOwnTraffic() (owntraffic.Policy, *owntraffic.Session, owntraffic.Result) {
	appTraffic.mu.Lock()
	defer appTraffic.mu.Unlock()
	return cloneOwnTraffic(appTraffic.policy), appTraffic.session, appTraffic.state
}

// OpenOwnTrafficPath borrows the current route for engine lookups. Use its
// session to resolve or dial, and invoke Path.Release when finished.
func OpenOwnTrafficPath(ctx context.Context) (owntraffic.Path, *owntraffic.Session, owntraffic.Policy, error) {
	appTraffic.mu.Lock()
	backend, session, policy := appTraffic.backend, appTraffic.session, cloneOwnTraffic(appTraffic.policy)
	appTraffic.mu.Unlock()
	if session == nil {
		return owntraffic.Path{}, nil, policy, owntraffic.Unsupported
	}
	path, err := backend.Open(ctx, session, policy)
	return path, session, policy, err
}

func cloneOwnTraffic(p owntraffic.Policy) owntraffic.Policy {
	if p.DNS != nil {
		dns := *p.DNS
		p.DNS = &dns
	}
	p.Candidates = append([]owntraffic.Candidate(nil), p.Candidates...)
	for i := range p.Candidates {
		if dns := p.Candidates[i].BootstrapDNS; dns != nil {
			clone := *dns
			p.Candidates[i].BootstrapDNS = &clone
		}
	}
	return p
}

func (b *ownTrafficBroker) admitLocked(p owntraffic.Policy, install bool) error {
	if p.Revision < b.policy.Revision {
		return owntraffic.Stale
	}
	data, _ := json.Marshal(p)
	fingerprint := sha256.Sum256(data)
	if p.Revision == b.policy.Revision {
		old := b.policy
		if p.Kind != old.Kind ||
			p.InitialDirect != old.InitialDirect || p.Proxy != old.Proxy || p.SystemDNS != old.SystemDNS ||
			!reflect.DeepEqual(p.DNS, old.DNS) {
			return owntraffic.Stale
		}
		if prior, ok := b.scopes[p.Scope]; ok && prior != fingerprint {
			return owntraffic.Stale
		}
		if install {
			b.policy = cloneOwnTraffic(p)
			if p.Kind == owntraffic.UnavailableWay {
				next := b.state.Failed(p.Reason)
				b.stateOwner = p.Scope
				if b.state != next {
					b.state = next
					emitOwnTraffic(next)
				}
			}
		}
	} else {
		b.policy = cloneOwnTraffic(p)
		b.scopes = make(map[string][sha256.Size]byte)
		if b.session == nil {
			b.session = owntraffic.NewSession()
		}
		b.invalidateLocked()
	}
	b.scopes[p.Scope] = fingerprint
	return nil
}

func (b *ownTrafficBroker) status() owntraffic.Result {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state.Generation == 0 {
		return b.state.Failed(owntraffic.Unsupported)
	}
	return b.state
}

func (x *CoreController) replayOwnTraffic() {
	appTraffic.mu.Lock()
	defer appTraffic.mu.Unlock()
	x.emitOwnTraffic(appTraffic.state)
}

func (b *ownTrafficBroker) report(session *owntraffic.Session, scope string, reason owntraffic.Failure) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.session != session {
		return
	}
	next := b.state
	if reason == "" {
		if b.stateOwner != "" && b.stateOwner != scope {
			return
		}
		next.Phase, next.Reason = owntraffic.Ready, ""
	} else {
		next = next.Failed(reason)
	}
	if next == b.state {
		return
	}
	b.state = next
	if reason == "" {
		b.stateOwner = ""
	} else {
		b.stateOwner = scope
	}
	emitOwnTraffic(next)
}

func (b *ownTrafficBroker) open(ctx context.Context, p owntraffic.Policy) ownTrafficReply {
	b.mu.Lock()
	if err := b.admitLocked(p, false); err != nil {
		state := b.state
		b.mu.Unlock()
		return ownTrafficReply{Result: state.Failed(owntraffic.Reason(err))}
	}
	state, session, backend := b.state, b.session, b.backend
	if b.pending >= 8 {
		b.mu.Unlock()
		return ownTrafficReply{Result: state.Failed(owntraffic.Destination)}
	}
	b.pending++
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.pending--
		b.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	path, err := backend.Open(ctx, session, p)
	if err != nil {
		reason := owntraffic.Reason(err)
		if reason != owntraffic.Stale {
			b.report(session, p.Scope, reason)
		}
		return ownTrafficReply{Result: state.Failed(reason)}
	}
	b.mu.Lock()
	current := b.session == session
	binding := [2]string{path.ID, path.ResolverID}
	if previous, ok := b.paths[p.Scope]; current && ok && previous != binding {
		b.invalidateLocked()
		current = false
	}
	if current {
		if b.paths == nil {
			b.paths = make(map[string][2]string)
		}
		b.paths[p.Scope] = binding
	}
	b.mu.Unlock()
	if !current {
		if path.Release != nil {
			path.Release()
		}
		return ownTrafficReply{Result: state.Failed(owntraffic.Stale)}
	}
	info, err := linkrelay.OpenOwnTraffic(session, path, owntraffic.Scope{Owner: p.Scope, LocalHost: p.LocalHost}, func(reason owntraffic.Failure) {
		switch reason {
		case "", owntraffic.Unavailable, owntraffic.Offline, owntraffic.NoEligibleRoute, owntraffic.Unsupported,
			owntraffic.BootstrapRefused, owntraffic.Identity:
			b.report(session, p.Scope, reason)
		}
	})
	b.mu.Lock()
	current = b.session == session
	if current {
		state = b.state
	}
	b.mu.Unlock()
	if !current {
		linkrelay.Close(info.ID)
		return ownTrafficReply{Result: state.Failed(owntraffic.Stale)}
	}
	if err != nil {
		return ownTrafficReply{Result: state.Failed(owntraffic.Destination)}
	}
	if state.Reason != "" {
		state.Phase, state.Reason = owntraffic.Waiting, ""
	}
	return ownTrafficReply{Result: state, Lease: &info}
}

type ownTrafficRequest struct {
	Mode    string             `json:"mode"`
	Version int                `json:"version"`
	Command string             `json:"command"`
	Policy  *owntraffic.Policy `json:"policy,omitempty"`
}

type ownTrafficReply struct {
	owntraffic.Result
	Lease *linkrelay.Info `json:"lease,omitempty"`
}

// OwnTrafficCommand multiplexes the versioned protocol over OpenLinkRelay.
func OwnTrafficCommand(data []byte) (string, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return "", false
	}
	managed := false
	for key := range fields {
		managed = managed || strings.EqualFold(key, "mode")
	}
	if !managed {
		return "", false
	}
	reply := appTraffic.command(data)
	wire, _ := json.Marshal(reply)
	return string(wire), true
}

func (b *ownTrafficBroker) command(data []byte) ownTrafficReply {
	var req ownTrafficRequest
	bad := ownTrafficReply{Result: owntraffic.Result{}.Failed(owntraffic.InvalidPolicy)}
	if owntraffic.DecodeStrict(data, &req) != nil || req.Mode != "ownTraffic" || req.Version != owntraffic.Version {
		return bad
	}
	switch req.Command {
	case "status":
		if req.Policy == nil {
			return ownTrafficReply{Result: b.status()}
		}
	case "open", "install":
		if req.Policy == nil || req.Policy.Validate() != nil {
			return bad
		}
		if req.Command == "open" {
			return b.open(context.Background(), *req.Policy)
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if err := b.admitLocked(*req.Policy, true); err != nil {
			return ownTrafficReply{Result: b.state.Failed(owntraffic.Reason(err))}
		}
		return ownTrafficReply{Result: b.state}
	}
	return bad
}

func emitOwnTraffic(state owntraffic.Result) {
	if x := globalController.Load(); x != nil {
		x.emitOwnTraffic(state)
	}
}

func (x *CoreController) emitOwnTraffic(state owntraffic.Result) {
	if state.Generation != 0 {
		wire, _ := json.Marshal(state)
		x.emitStatus(OwnTrafficEvent, string(wire))
	}
}

func installOwnTrafficPolicy(p *owntraffic.Policy) error {
	if p == nil {
		return nil
	}
	appTraffic.mu.Lock()
	defer appTraffic.mu.Unlock()
	return appTraffic.admitLocked(*p, true)
}
