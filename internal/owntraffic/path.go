package owntraffic

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strconv"
	"sync"
	"time"
)

type Backend struct {
	// Physical binds transport sockets and System DNS to the eligible non-VPN interface.
	// System DNS must query the exact name, without a search list or multicast.
	// The platform reports Offline only when it knows there is no network.
	Physical func(context.Context) (Path, error)
	// ActiveServer may lend an already proven, eligible route.
	ActiveServer  func(context.Context, Policy) (Path, bool)
	CandidateHost func(Candidate) (string, error)
	// Server preserves the original identity and consumes only Endpoint.Addresses
	// on the previous path. A lazy dial is insufficient. The context bounds setup.
	Server func(context.Context, *Session, Policy, Candidate, Path, Endpoint) (Path, error)
}

type firstHop struct {
	engine, link, host string
}

type provenServer struct {
	anchor     firstHop
	seed       Policy
	host       string
	seedLookup bool
	resolver   Path
}

func anchorOf(c Candidate, host string) firstHop {
	return firstHop{c.Engine, c.Link, normalizeName(host)}
}

func (b Backend) Open(ctx context.Context, s *Session, p Policy) (Path, error) {
	if err := p.Validate(); err != nil {
		return Path{}, err
	}
	if p.Kind == UnavailableWay {
		return Path{}, p.Reason
	}
	if err := s.contextError(ctx); err != nil {
		return Path{}, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()

	if p.Kind == Server {
		select {
		case s.selectServer <- struct{}{}:
			defer func() { <-s.selectServer }()
		case <-ctx.Done():
			return Path{}, s.contextError(ctx)
		}
		if err := s.contextError(ctx); err != nil {
			return Path{}, err
		}
		if b.ActiveServer != nil {
			if path, ok := b.ActiveServer(ctx, p); ok {
				path, err := checkedPath(ctx, s, path, nil)
				if err != nil {
					return Path{}, err
				}
				s.mu.Lock()
				if s.ctx.Err() == nil {
					snapshot := p.Clone()
					s.activePolicy = &snapshot
				}
				s.mu.Unlock()
				return p.ServerDNS(s, holdPath(path)), nil
			}
		}
		if b.Server == nil || b.CandidateHost == nil {
			return Path{}, Unsupported
		}
	}
	if b.Physical == nil {
		return Path{}, Unsupported
	}
	if err := s.contextError(ctx); err != nil {
		return Path{}, err
	}
	physical, err := b.Physical(ctx)
	physical, err = checkedPath(ctx, s, physical, err)
	if err != nil {
		return Path{}, err
	}
	physical = holdPath(physical)
	if p.Kind == Server {
		defer release(physical)
		return b.server(ctx, s, p, physical)
	}
	var path Path
	switch p.Kind {
	case PhysicalDirect:
		path = physical
		path.Release = nil
		path, err = p.pathDNS(s, path, true)
	case ExternalProxy:
		path, err = p.proxy(ctx, s, physical)
	}
	if err != nil {
		release(physical)
		if canceled := s.contextError(ctx); canceled != nil {
			return Path{}, canceled
		}
		return Path{}, err
	}
	endPath := path.Release
	path.Release = func() {
		if endPath != nil {
			endPath()
		}
		release(physical)
	}
	path, err = checkedPath(ctx, s, path, nil)
	if err != nil {
		return Path{}, err
	}
	return holdPath(path), nil
}

// Cache fills can outlive the lease whose resolver started them.
func holdPath(path Path) Path {
	if path.Release == nil {
		return path
	}
	release := path.Release
	var mu sync.Mutex
	refs := 1
	drop := func() {
		mu.Lock()
		refs--
		last := refs == 0
		mu.Unlock()
		if last {
			release()
		}
	}
	path.Release = sync.OnceFunc(drop)
	path.hold = func() (func(), bool) {
		mu.Lock()
		defer mu.Unlock()
		if refs == 0 {
			return nil, false
		}
		refs++
		return sync.OnceFunc(drop), true
	}
	return path
}

func checkedPath(ctx context.Context, s *Session, path Path, err error) (Path, error) {
	if canceled := s.contextError(ctx); canceled != nil {
		err = canceled
	} else if err == nil && (path.ID == "" || path.Dial == nil) {
		err = Unsupported
	}
	if err != nil {
		release(path)
		return Path{}, Reason(err)
	}
	return path, nil
}

func release(path Path) {
	if path.Release != nil {
		path.Release()
	}
}

func (p Policy) pathDNS(s *Session, path Path, allowLocalLiteral bool) (Path, error) {
	if p.DNS == nil {
		return path, nil
	}
	resolver := *p.DNS
	if resolver.TLSName == "" {
		return Path{}, NoEligibleRoute
	}
	if _, ok := resolver.literalAddress(); ok {
		return withDNS(path, resolver, allowLocalLiteral)
	}
	if path.Lookup == nil {
		return Path{}, NoEligibleRoute
	}
	host, port, _ := splitAddress(resolver.Address)
	carrier := path
	path.ResolverID = resolverKey(resolver, false) + "|via|" + carrier.ResolverID
	path.Lookup = func(ctx context.Context, name string, family Family) (Answers, error) {
		endpoint, err := s.Resolve(ctx, carrier, Scope{Owner: p.Scope}, host, AnyFamily)
		if err != nil {
			return Answers{}, err
		}
		var last error
		for i, ip := range endpoint.Addresses {
			checked := resolver
			checked.Address = netip.AddrPortFrom(ip, port).String()
			lookup, err := checked.Resolver(carrier.Dial, false)
			if err != nil {
				return Answers{}, err
			}
			attempt, cancel := ctx, func() {}
			if remaining := len(endpoint.Addresses) - i; remaining > 1 {
				budget := lookupTimeout
				if deadline, ok := ctx.Deadline(); ok {
					budget = time.Until(deadline)
				}
				attempt, cancel = context.WithTimeout(ctx, budget/time.Duration(remaining))
			}
			answer, err := lookup(attempt, name, family)
			if cause := context.Cause(attempt); cause != nil {
				err = Reason(cause)
			}
			cancel()
			if err == nil || !retryDial(err) {
				return answer, err
			}
			last = preferredError(last, err)
			if err := s.contextError(ctx); err != nil {
				return Answers{}, err
			}
		}
		return Answers{}, last
	}
	return path, nil
}

// ServerDNS binds the policy's in-path DNS resolver onto path without falling back to System DNS.
func (p Policy) ServerDNS(s *Session, path Path) Path {
	configured, err := p.pathDNS(s, path, false)
	if err == nil {
		return configured
	}
	path.Lookup = func(context.Context, string, Family) (Answers, error) { return Answers{}, err }
	path.ResolverID = resolverKey(*p.DNS, false)
	return path
}

func withDNS(path Path, dns DNS, local bool) (Path, error) {
	lookup, err := dns.Resolver(path.Dial, local)
	if err != nil {
		return Path{}, err
	}
	path.ResolverID = resolverKey(dns, local)
	path.Lookup = lookup
	return path, nil
}

func resolverKey(dns DNS, local bool) string {
	return dns.Transport + "|" + dns.Address + "|" + dns.TLSName + "|" + dns.Path + "|" + strconv.FormatBool(local)
}

func (p Policy) canResolveOn(hasLookup bool) bool {
	if p.DNS == nil {
		return hasLookup
	}
	if p.DNS.TLSName == "" {
		return false
	}
	if _, ok := p.DNS.literalAddress(); ok {
		return p.DNS.eligible(false)
	}
	return hasLookup
}

func (b Backend) server(ctx context.Context, s *Session, p Policy, physical Path) (Path, error) {
	s.mu.Lock()
	proof, proven := s.proven[physical.ID]
	activePolicy := s.activePolicy
	s.mu.Unlock()
	var active Path
	if activePolicy != nil {
		var ok bool
		if b.ActiveServer != nil {
			active, ok = b.ActiveServer(ctx, *activePolicy)
		}
		if ok {
			var err error
			active, err = checkedPath(ctx, s, active, nil)
			if err != nil {
				return Path{}, err
			}
			active = holdPath(active)
			defer release(active)
		} else {
			active = Path{}
			s.mu.Lock()
			s.activePolicy = nil
			s.mu.Unlock()
		}
	}
	var routed Path
	defer func() { release(routed) }()
	last := error(NoEligibleRoute)
	hosts := make([]string, len(p.Candidates))
	for i, candidate := range p.Candidates {
		host, err := b.CandidateHost(candidate)
		if err == nil && validHost(host) {
			hosts[i] = host
		} else if err != nil {
			last = Reason(err)
		}
	}
	for _, literalFirst := range []bool{true, false} {
		for i, candidate := range p.Candidates {
			host := hosts[i]
			if host == "" {
				continue
			}
			_, err := netip.ParseAddr(host)
			if (err == nil) != literalFirst {
				continue
			}
			anchor := anchorOf(candidate, host)
			throughEstablished := !literalFirst && (proven && anchor != proof.anchor || !proven && active.ID != "")
			var endpoint Endpoint
			if throughEstablished {
				if routed.ID == "" {
					routed, err = b.borrowServer(ctx, s, p, physical, proof, active)
				} else {
					err = nil
				}
				if err == nil {
					endpoint, err = s.Resolve(ctx, p.ServerDNS(s, routed), Scope{Owner: p.Scope, AllowServer: true}, host, AnyFamily)
				}
			} else {
				endpoint, err = p.ResolveFirstHop(ctx, s, physical, candidate, host)
			}
			if err == nil {
				if !throughEstablished && proof.anchor == anchor && proof.resolver.hold != nil &&
					proof.resolver.server == anchor && reflect.DeepEqual(proof.seed.DNS, p.DNS) {
					if drop, ok := proof.resolver.hold(); ok {
						reused := proof.resolver
						reused.Release = drop
						return p.ServerDNS(s, reused), nil
					}
				}
				var path Path
				path, err = b.openServer(ctx, s, p, candidate, physical, endpoint)
				if err == nil {
					if proof.anchor == (firstHop{}) && !throughEstablished {
						seed := p
						seed.Candidates = []Candidate{candidate}
						proof.anchor, proof.seed, proof.host = anchor, seed.Clone(), host
					}
					if proof.anchor == anchor {
						proof.seedLookup = path.Lookup != nil
					}
					if throughEstablished {
						// A replacement must not keep every previous server alive.
						proof.resolver = routed
					} else {
						proof.resolver = path
					}
					s.mu.Lock()
					if s.ctx.Err() == nil {
						s.proven[physical.ID] = proof
					}
					s.mu.Unlock()
					return p.ServerDNS(s, path), nil
				}
				if !literalFirst && !proven && active.ID == "" {
					return Path{}, err
				}
			}
			if errors.Is(err, Offline) || errors.Is(err, Stale) || errors.Is(err, Identity) {
				return Path{}, err
			}
			if last == NoEligibleRoute || Reason(last) == Destination || err == Unavailable {
				last = err
			}
		}
	}
	return Path{}, last
}

// borrowServer reuses a live resolver, or reopens the one approved physical seed after idle expiry.
func (b Backend) borrowServer(ctx context.Context, s *Session, p Policy, physical Path, proof provenServer, active Path) (Path, error) {
	if path := proof.resolver; path.hold != nil && p.canResolveOn(path.Lookup != nil) {
		if drop, ok := path.hold(); ok {
			path.Release = drop
			return path, nil
		}
	}
	if active.ID != "" && p.canResolveOn(active.Lookup != nil) {
		active.Release = nil
		return active, nil
	}
	if proof.anchor == (firstHop{}) {
		if active.ID != "" {
			return Path{}, NoEligibleRoute
		}
		return Path{}, BootstrapRefused
	}
	if !p.canResolveOn(proof.seedLookup) {
		return Path{}, NoEligibleRoute
	}
	candidate := proof.seed.Candidates[0]
	endpoint, err := proof.seed.ResolveFirstHop(ctx, s, physical, candidate, proof.host)
	if err != nil {
		return Path{}, err
	}
	return b.openServer(ctx, s, proof.seed, candidate, physical, endpoint)
}

func (b Backend) openServer(ctx context.Context, s *Session, p Policy, c Candidate, physical Path, endpoint Endpoint) (Path, error) {
	dropResolver := func() {}
	if endpoint.hold != nil {
		var ok bool
		dropResolver, ok = endpoint.hold()
		if !ok {
			return Path{}, Stale
		}
	}
	path, err := b.Server(ctx, s, p, c, physical, endpoint)
	path, err = checkedPath(ctx, s, path, err)
	if err != nil {
		dropResolver()
		return Path{}, err
	}
	dropPhysical := func() {}
	if physical.hold != nil {
		var ok bool
		dropPhysical, ok = physical.hold()
		if !ok {
			release(path)
			dropResolver()
			return Path{}, Stale
		}
	}
	closeServer := path.Release
	path.Release = func() {
		if closeServer != nil {
			closeServer()
		}
		dropResolver()
		dropPhysical()
	}
	path.server = anchorOf(c, endpoint.Name)
	path.endpoint = endpoint
	return holdPath(path), nil
}

// ResolveFirstHop resolves a server's physical entry with the policy's bootstrap rule.
func (p Policy) ResolveFirstHop(ctx context.Context, s *Session, physical Path, candidate Candidate, host string) (Endpoint, error) {
	return p.resolveAnchor(ctx, s, physical, candidate, host, Scope{Owner: p.Scope, AllowServer: true})
}

func (p Policy) resolveAnchor(ctx context.Context, s *Session, physical Path, c Candidate, host string, scope Scope) (Endpoint, error) {
	path := physical
	if _, err := netip.ParseAddr(host); err != nil {
		resolver, err := p.BootstrapResolver(c)
		if err != nil {
			return Endpoint{}, err
		}
		if resolver != nil {
			path, err = withDNS(path, *resolver, resolver == p.DNS)
			if err != nil {
				return Endpoint{}, err
			}
		} else if path.Lookup == nil {
			return Endpoint{}, NoEligibleRoute
		}
	}
	if p.Kind == Server {
		path.bootstrap = anchorOf(c, host)
	}
	endpoint, err := s.Resolve(ctx, path, scope, host, AnyFamily)
	if errors.Is(err, Destination) {
		err = BootstrapRefused
	}
	return endpoint, err
}
