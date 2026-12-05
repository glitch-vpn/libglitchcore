package owntraffic

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"sync"
)

type Backend struct {
	// Physical binds TCP and System DNS to the eligible non-VPN interface.
	// System DNS must query the exact name, without a search list or multicast.
	// The platform reports Offline only when it knows there is no network.
	Physical func(context.Context) (Path, error)
	// ActiveServer may lend an already proven, eligible route.
	ActiveServer  func(context.Context, Policy) (Path, bool)
	CandidateHost func(Candidate) (string, error)
	// Server preserves the original identity and consumes only Endpoint.Addresses
	// on the previous path. A lazy dial is insufficient. The context bounds setup.
	Server func(context.Context, *Session, Scope, Candidate, Path, Endpoint) (Path, error)
}

func (b Backend) Open(ctx context.Context, s *Session, p Policy) (Path, error) {
	if err := p.Validate(); err != nil {
		return Path{}, err
	}
	if p.Kind == UnavailableWay {
		return Path{}, p.Reason
	}
	if s.ctx.Err() != nil || ctx.Err() != nil {
		return Path{}, Stale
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
			return Path{}, Stale
		}
		if s.ctx.Err() != nil || ctx.Err() != nil {
			return Path{}, Stale
		}
		if b.ActiveServer != nil {
			if path, ok := b.ActiveServer(ctx, p); ok {
				path, err := checkedPath(ctx, s, path, nil)
				return holdPath(path), err
			}
		}
		if b.Server == nil || b.CandidateHost == nil {
			return Path{}, Unsupported
		}
	}
	if b.Physical == nil {
		return Path{}, Unsupported
	}
	physical, err := b.Physical(ctx)
	physical, err = checkedPath(ctx, s, physical, err)
	if err != nil {
		return Path{}, err
	}
	physical = holdPath(physical)
	var path Path
	switch p.Kind {
	case PhysicalDirect:
		path, err = p.direct(ctx, s, physical)
	case ExternalProxy:
		path, err = p.proxy(ctx, s, physical)
	case Server:
		path, err = b.server(ctx, s, p, physical)
	}
	if err != nil {
		release(physical)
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
	return holdPath(path), err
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
	switch {
	case s.ctx.Err() != nil || ctx.Err() != nil:
		err = Stale
	case err == nil && (path.ID == "" || path.Dial == nil):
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

func (p Policy) direct(ctx context.Context, s *Session, physical Path) (Path, error) {
	path := physical
	path.Release = nil
	if p.DNS == nil {
		return path, nil
	}
	resolver := *p.DNS
	if resolver.TLSName == "" {
		return Path{}, NoEligibleRoute
	}
	host, port, _ := splitAddress(resolver.Address)
	if _, err := netip.ParseAddr(host); err != nil {
		endpoint, err := s.Resolve(ctx, physical, Scope{Owner: p.Scope, AllowLocal: true}, host, AnyFamily)
		if err != nil {
			return Path{}, err
		}
		resolver.Address = netip.AddrPortFrom(endpoint.Addresses[0], port).String()
	}
	return withDNS(path, resolver, true)
}

func withDNS(path Path, dns DNS, local bool) (Path, error) {
	lookup, err := dns.Resolver(path.Dial, local)
	if err != nil {
		return Path{}, err
	}
	path.ResolverID = dns.Transport + "|" + dns.Address + "|" + dns.TLSName + "|" + dns.Path + "|" + strconv.FormatBool(local)
	path.Lookup = lookup
	return path, nil
}

func (b Backend) server(ctx context.Context, s *Session, p Policy, physical Path) (Path, error) {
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
			endpoint, err := p.resolveAnchor(ctx, s, physical, candidate, host, false)
			if err == nil {
				path, openErr := b.Server(ctx, s, Scope{Owner: p.Scope}, candidate, physical, endpoint)
				path, err = checkedPath(ctx, s, path, openErr)
				if err == nil {
					s.mu.Lock()
					if s.ctx.Err() == nil {
						s.proven[physical.ID] = true
					}
					s.mu.Unlock()
					return path, nil
				}
				if !literalFirst {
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

func (p Policy) resolveAnchor(ctx context.Context, s *Session, physical Path, c Candidate, host string, local bool) (Endpoint, error) {
	path := physical
	if _, err := netip.ParseAddr(host); err != nil {
		resolver, err := p.bootstrap(c)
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
	path.bootstrap = p.Kind == Server
	endpoint, err := s.Resolve(ctx, path, Scope{Owner: p.Scope, AllowLocal: local}, host, AnyFamily)
	if errors.Is(err, Destination) {
		err = BootstrapRefused
	}
	return endpoint, err
}
