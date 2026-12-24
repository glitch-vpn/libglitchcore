package owntraffic

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// SetupBudget bounds a single own-traffic resolution or server-dial setup.
const SetupBudget = 15 * time.Second

const (
	lookupTimeout = 5 * time.Second
	unknownTTL    = 30 * time.Second
	failureTTL    = time.Second
	maxEntries    = 512
	maxAnswers    = 32
)

type Family uint8

const (
	AnyFamily Family = 0
	IPv4      Family = 4
	IPv6      Family = 6
)

type Answers struct {
	Addresses []netip.Addr
	TTL       time.Duration
	TTLKnown  bool
}

type Lookup func(context.Context, string, Family) (Answers, error)
type Dial func(context.Context, string, string) (net.Conn, error)

// Path identifies the actual egress and resolver. Dial receives a checked literal host:port.
// Dial returns a typed route failure only when the adapter has evidence about the route.
type Path struct {
	ID         string
	ResolverID string
	Lookup     Lookup
	Dial       Dial
	Release    func()
	hold       func() (func(), bool)
	bootstrap  firstHop
	server     firstHop
	endpoint   Endpoint
}

// ServerEndpoint returns the address set checked while opening this exact carrier.
func (p Path) ServerEndpoint(candidate Candidate, host string) (Endpoint, bool) {
	return p.endpoint, p.server != (firstHop{}) && p.server == anchorOf(candidate, host)
}

type Scope struct {
	Owner       string
	AllowLocal  bool
	AllowServer bool // permits loopback, private, and 100.64.0.0/10 for VPN server dials
	LocalHost   string
}

// ServerLiteralEndpoint validates a literal server address without a session or policy lookup.
func ServerLiteralEndpoint(host string) (Endpoint, bool, error) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return Endpoint{}, false, nil
	}
	ip = ip.Unmap()
	if !allowedForScope(ip, false, true) {
		return Endpoint{}, true, AddressRejected
	}
	return Endpoint{Name: host, Addresses: []netip.Addr{ip}}, true, nil
}

// Endpoint keeps the caller's identity for TLS, REALITY and HTTP authority.
type Endpoint struct {
	Name              string
	Addresses         []netip.Addr
	ExpiresAt         time.Time
	keepForGeneration bool
	refs              []lookupRef
	refresh           func(context.Context) (Endpoint, error)
	hold              func() (func(), bool)
}

// KeepForGeneration reports whether this endpoint is a first-hop answer held
// for the whole generation without re-querying the physical resolver.
func (e Endpoint) KeepForGeneration() bool { return e.keepForGeneration }

// CurrentEndpoint refreshes an expired answer only on the path that resolved it.
func (s *Session) CurrentEndpoint(ctx context.Context, endpoint Endpoint) (Endpoint, error) {
	if err := s.contextError(ctx); err != nil {
		return Endpoint{}, err
	}
	if endpoint.keepForGeneration || endpoint.ExpiresAt.IsZero() || s.now().Before(endpoint.ExpiresAt) {
		return endpoint, nil
	}
	if endpoint.refresh == nil {
		return Endpoint{}, Stale
	}
	return endpoint.refresh(ctx)
}

// RetryEndpoint drops the failed answers without changing their resolver.
// First-hop bootstrap answers stay on the checked set for the generation.
func (s *Session) RetryEndpoint(ctx context.Context, endpoint Endpoint) (Endpoint, error) {
	if err := s.contextError(ctx); err != nil {
		return Endpoint{}, err
	}
	if endpoint.keepForGeneration {
		return endpoint, nil
	}
	if endpoint.refresh == nil {
		return Endpoint{}, Unavailable
	}
	s.forget(endpoint.refs)
	return endpoint.refresh(ctx)
}

type cacheKey struct {
	path, resolver, name string
	scope                Scope
	family               Family
	bootstrap            firstHop
}

type lookupRef struct {
	key   cacheKey
	entry *cacheEntry
}

type cacheEntry struct {
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	finished bool
	expires  time.Time
	ips      []netip.Addr
	err      error
}

type resolvedKey struct {
	key  string
	name string
}

type resolvedEntry struct {
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	endpoint Endpoint
	err      error
}

type Session struct {
	ctx          context.Context
	cancel       context.CancelFunc
	now          func() time.Time
	mu           sync.Mutex
	entries      map[cacheKey]*cacheEntry
	resolved     map[resolvedKey]*resolvedEntry
	proven       map[string]provenServer
	activePolicy *Policy
	selectServer chan struct{}
}

func NewSession() *Session {
	ctx, cancel := context.WithCancel(context.Background())
	return &Session{ctx: ctx, cancel: cancel, now: time.Now, entries: make(map[cacheKey]*cacheEntry),
		resolved: make(map[resolvedKey]*resolvedEntry), proven: make(map[string]provenServer), selectServer: make(chan struct{}, 1)}
}

func (s *Session) Context() context.Context { return s.ctx }

func (s *Session) contextError(ctx context.Context) error {
	if s.ctx.Err() != nil {
		return Stale
	}
	if err := context.Cause(ctx); err != nil {
		return Reason(err)
	}
	return nil
}

func (s *Session) Close() {
	s.cancel()
	s.mu.Lock()
	clear(s.entries)
	clear(s.resolved)
	clear(s.proven)
	s.activePolicy = nil
	s.mu.Unlock()
}

func cloneEndpoint(ep Endpoint) Endpoint {
	ep.Addresses = slices.Clone(ep.Addresses)
	ep.refs = slices.Clone(ep.refs)
	return ep
}

// StoreCached replaces the cached endpoint for (key, host) in this session.
func (s *Session) StoreCached(key, host string, endpoint Endpoint) {
	name := normalizeName(host)
	if name == "" {
		return
	}
	done := make(chan struct{})
	close(done)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return
	}
	s.resolved[resolvedKey{key: key, name: name}] = &resolvedEntry{
		done:     done,
		endpoint: cloneEndpoint(endpoint),
	}
}

// ResolveCached returns an unexpired cached endpoint for (key, host) without
// invoking resolve, or coalesces a single resolve call and caches its answer.
// Only the leader that ran resolve receives a non-nil release callback.
func (s *Session) ResolveCached(ctx context.Context, key, host string, resolve func(context.Context) (Endpoint, func(), error)) (Endpoint, func(), func(), bool, error) {
	return s.ResolveCachedWithJoinCheck(ctx, key, host, nil, func(work context.Context, _ <-chan struct{}) (Endpoint, func(), error) {
		return resolve(work)
	})
}

// ResolveCachedWithJoinCheck identifies each lookup by its completion channel.
// The join check runs under the cache lock and must not call back into Session.
func (s *Session) ResolveCachedWithJoinCheck(ctx context.Context, key, host string, join func(<-chan struct{}) error, resolve func(context.Context, <-chan struct{}) (Endpoint, func(), error)) (Endpoint, func(), func(), bool, error) {
	if err := s.contextError(ctx); err != nil {
		return Endpoint{}, nil, nil, false, err
	}
	name := normalizeName(host)
	if name == "" {
		return Endpoint{}, nil, nil, false, AddressRejected
	}
	rk := resolvedKey{key: key, name: name}
	makeForget := func(entry *resolvedEntry, refs []lookupRef) func() {
		return func() {
			s.mu.Lock()
			if s.resolved[rk] == entry {
				delete(s.resolved, rk)
			}
			s.mu.Unlock()
			s.forget(refs)
		}
	}

	s.mu.Lock()
	if err := s.contextError(ctx); err != nil {
		s.mu.Unlock()
		return Endpoint{}, nil, nil, false, err
	}
	entry := s.resolved[rk]
	if entry != nil {
		select {
		case <-entry.done:
			if entry.err == nil && (entry.endpoint.keepForGeneration || entry.endpoint.ExpiresAt.IsZero() || s.now().Before(entry.endpoint.ExpiresAt)) {
				ep := cloneEndpoint(entry.endpoint)
				s.mu.Unlock()
				return ep, makeForget(entry, ep.refs), nil, true, nil
			}
			entry = nil
		default:
			if join != nil {
				if err := join(entry.done); err != nil {
					s.mu.Unlock()
					return Endpoint{}, nil, nil, false, err
				}
			}
		}
	}
	leader := entry == nil
	var releaseCh chan func()
	if leader {
		workBase := context.WithoutCancel(ctx)
		var work context.Context
		var workCancel context.CancelFunc
		if deadline, ok := ctx.Deadline(); ok {
			work, workCancel = context.WithDeadlineCause(workBase, deadline, Unavailable)
		} else {
			work, workCancel = context.WithTimeoutCause(workBase, SetupBudget, Unavailable)
		}
		stopSession := context.AfterFunc(s.ctx, workCancel)
		entry = &resolvedEntry{done: make(chan struct{}), cancel: workCancel}
		s.resolved[rk] = entry
		releaseCh = make(chan func(), 1)
		type resolveResult struct {
			ep  Endpoint
			rel func()
			err error
		}
		resCh := make(chan resolveResult, 1)
		go func() {
			ep, rel, rerr := resolve(work, entry.done)
			resCh <- resolveResult{ep: ep, rel: rel, err: rerr}
		}()
		go func() {
			defer stopSession()
			defer workCancel()
			var ep Endpoint
			var rel func()
			var rerr error
			select {
			case res := <-resCh:
				ep, rel, rerr = res.ep, res.rel, res.err
			case <-work.Done():
				rerr = s.contextError(work)
				if rerr == nil {
					rerr = Unavailable
				}
				go func() {
					if late := <-resCh; late.rel != nil {
						late.rel()
					}
				}()
			}
			if cerr := s.contextError(work); cerr != nil && (rerr == nil || errors.Is(rerr, context.DeadlineExceeded) || errors.Is(rerr, context.Canceled)) {
				rerr = cerr
			}
			if rerr != nil && rel != nil {
				rel()
				rel = nil
			}
			if rel != nil {
				releaseCh <- rel
			}
			s.mu.Lock()
			if rerr == nil {
				entry.endpoint = cloneEndpoint(ep)
			} else {
				entry.err = rerr
				if s.resolved[rk] == entry {
					delete(s.resolved, rk)
				}
			}
			close(entry.done)
			s.mu.Unlock()
		}()
	}
	entry.waiters++
	s.mu.Unlock()

	select {
	case <-entry.done:
	case <-ctx.Done():
	case <-s.ctx.Done():
	}

	s.mu.Lock()
	entry.waiters--
	canceledErr := s.contextError(ctx)
	if canceledErr != nil {
		done := false
		select {
		case <-entry.done:
			done = true
		default:
		}
		if entry.waiters == 0 && !done && s.resolved[rk] == entry {
			delete(s.resolved, rk)
			entry.cancel()
		}
		s.mu.Unlock()
		if leader {
			go func() {
				<-entry.done
				select {
				case rel := <-releaseCh:
					rel()
				default:
				}
			}()
		}
		return Endpoint{}, nil, nil, false, canceledErr
	}
	ep, rerr := cloneEndpoint(entry.endpoint), entry.err
	s.mu.Unlock()

	var rel func()
	if leader {
		select {
		case rel = <-releaseCh:
		default:
		}
	}
	if rerr != nil {
		if rel != nil {
			rel()
		}
		return Endpoint{}, nil, nil, false, rerr
	}
	return ep, makeForget(entry, ep.refs), rel, !leader, nil
}

func (s *Session) Resolve(ctx context.Context, path Path, scope Scope, host string, family Family) (Endpoint, error) {
	return s.ResolveWithWaitCheck(ctx, path, scope, host, family, nil)
}

// ResolveWithWaitCheck checks each new or pending DNS answer before waiting for it.
// The check runs under the cache lock and must not re-enter Session. Its cancel
// function affects only this caller and family. Any returned cleanup runs outside
// the lock, even on rejection, and IPv4 and IPv6 cleanups may overlap.
func (s *Session) ResolveWithWaitCheck(ctx context.Context, path Path, scope Scope, host string, family Family, wait func(<-chan struct{}, func()) (func(), error)) (Endpoint, error) {
	if err := s.contextError(ctx); err != nil {
		return Endpoint{}, err
	}
	if family != AnyFamily && family != IPv4 && family != IPv6 {
		return Endpoint{}, InvalidPolicy
	}
	if scope.LocalHost != "" {
		scope.AllowLocal = SameHost(scope.LocalHost, host)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !allowedForScope(ip, scope.AllowLocal, scope.AllowServer) || !inFamily(ip, family) {
			return Endpoint{}, AddressRejected
		}
		return Endpoint{Name: host, Addresses: []netip.Addr{ip}}, nil
	}
	name := normalizeName(host)
	if name == "" {
		return Endpoint{}, AddressRejected
	}
	if path.ID == "" || path.Lookup == nil {
		return Endpoint{}, NoEligibleRoute
	}
	key := cacheKey{path: path.ID, resolver: path.ResolverID, name: name, scope: scope, family: family, bootstrap: path.bootstrap}
	resolved := func(ips []netip.Addr, refs []lookupRef) Endpoint {
		endpoint := makeEndpoint(host, ips, refs)
		endpoint.keepForGeneration = path.bootstrap != (firstHop{})
		endpoint.hold = path.hold
		endpoint.refresh = func(ctx context.Context) (Endpoint, error) {
			return s.Resolve(ctx, path, scope, host, family)
		}
		return endpoint
	}
	if family != AnyFamily {
		ips, ref, err := s.cached(ctx, key, path, wait)
		return resolved(ips, []lookupRef{ref}), err
	}

	type lookupResult struct {
		ips []netip.Addr
		ref lookupRef
		err error
	}
	v6 := make(chan lookupResult, 1)
	key6 := key
	key6.family = IPv6
	go func() {
		ips, ref, err := s.cached(ctx, key6, path, wait)
		v6 <- lookupResult{ips, ref, err}
	}()
	key.family = IPv4
	ip4, ref4, err4 := s.cached(ctx, key, path, wait)
	r6 := <-v6
	if err := s.contextError(ctx); err != nil {
		return Endpoint{}, err
	}
	for _, err := range []error{err4, r6.err} {
		if errors.Is(err, Identity) {
			return Endpoint{}, err
		}
	}
	ips := append(ip4, r6.ips...)
	if len(ips) == 0 {
		return Endpoint{}, preferredError(err4, r6.err)
	}
	refs := []lookupRef{ref4, r6.ref}
	if path.bootstrap != (firstHop{}) {
		s.pinForGeneration(refs)
	}
	return resolved(ips, refs), nil
}

func (s *Session) pinForGeneration(refs []lookupRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ref := range refs {
		if ref.entry != nil && ref.entry.finished {
			ref.entry.expires = time.Time{}
		}
	}
}

func makeEndpoint(host string, ips []netip.Addr, refs []lookupRef) Endpoint {
	endpoint := Endpoint{Name: host, Addresses: ips, refs: refs}
	for _, ref := range refs {
		if ref.entry != nil && ref.entry.err == nil && !ref.entry.expires.IsZero() {
			if until := ref.entry.expires; endpoint.ExpiresAt.IsZero() || until.Before(endpoint.ExpiresAt) {
				endpoint.ExpiresAt = until
			}
		}
	}
	return endpoint
}

func SameHost(a, b string) bool {
	if left, err := netip.ParseAddr(a); err == nil {
		right, err := netip.ParseAddr(b)
		return err == nil && left.Unmap() == right.Unmap()
	}
	name := normalizeName(a)
	return name != "" && name == normalizeName(b)
}

type lookupCompletionKey struct{}

// LookupCompletion identifies the DNS cache entry whose lookup is running.
func LookupCompletion(ctx context.Context) <-chan struct{} {
	id, _ := ctx.Value(lookupCompletionKey{}).(<-chan struct{})
	return id
}

func (s *Session) cached(ctx context.Context, key cacheKey, path Path, wait func(<-chan struct{}, func()) (func(), error)) ([]netip.Addr, lookupRef, error) {
	s.mu.Lock()
	if err := s.contextError(ctx); err != nil {
		s.mu.Unlock()
		return nil, lookupRef{}, err
	}
	entry := s.entries[key]
	var leave func()
	waitCtx := ctx
	var cancelWait context.CancelCauseFunc
	checkWait := func(id <-chan struct{}) (err error) {
		waitCtx, cancelWait = context.WithCancelCause(ctx)
		leave, err = wait(id, func() { cancelWait(Unavailable) })
		return err
	}
	defer func() {
		if leave != nil {
			leave()
		}
		if cancelWait != nil {
			cancelWait(nil)
		}
	}()
	if entry == nil || (entry.finished && !entry.expires.IsZero() && !s.now().Before(entry.expires)) {
		if key.bootstrap != (firstHop{}) {
			proof, proven := s.proven[key.path]
			if proven && proof.anchor != key.bootstrap || !proven && s.activePolicy != nil {
				s.mu.Unlock()
				return nil, lookupRef{}, BootstrapRefused
			}
		}
		if len(s.entries) >= maxEntries && !s.evict() {
			s.mu.Unlock()
			return nil, lookupRef{}, Destination
		}
		drop := func() {}
		if path.hold != nil {
			var ok bool
			drop, ok = path.hold()
			if !ok {
				s.mu.Unlock()
				return nil, lookupRef{}, Stale
			}
		}
		work, cancel := context.WithTimeout(s.ctx, lookupTimeout)
		entry = &cacheEntry{done: make(chan struct{}), cancel: cancel}
		if wait != nil {
			if err := checkWait(entry.done); err != nil {
				s.mu.Unlock()
				cancel()
				drop()
				return nil, lookupRef{}, err
			}
			work = context.WithValue(work, lookupCompletionKey{}, (<-chan struct{})(entry.done))
		}
		s.entries[key] = entry
		go func() {
			defer drop()
			s.fill(work, key, entry, path.Lookup)
		}()
	} else if !entry.finished && wait != nil {
		if err := checkWait(entry.done); err != nil {
			s.mu.Unlock()
			return nil, lookupRef{}, err
		}
	}
	entry.waiters++
	s.mu.Unlock()

	select {
	case <-entry.done:
	case <-waitCtx.Done():
	case <-s.ctx.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry.waiters--
	err := s.contextError(ctx)
	if err == nil && !entry.finished {
		err = s.contextError(waitCtx)
	}
	if err != nil {
		if entry.waiters == 0 && !entry.finished && s.entries[key] == entry {
			delete(s.entries, key)
			entry.cancel()
		}
		return nil, lookupRef{}, err
	}
	return slices.Clone(entry.ips), lookupRef{key, entry}, entry.err
}

func (s *Session) fill(ctx context.Context, key cacheKey, entry *cacheEntry, lookup Lookup) {
	defer entry.cancel()
	var answer Answers
	err := ctx.Err()
	if err == nil {
		answer, err = lookup(ctx, key.name, key.family)
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	var ips []netip.Addr
	if err == nil {
		for _, ip := range answer.Addresses {
			ip = ip.Unmap()
			if !allowedForScope(ip, key.scope.AllowLocal, key.scope.AllowServer) || !inFamily(ip, key.family) {
				err = AddressRejected
				break
			}
			if len(ips) < maxAnswers && !slices.Contains(ips, ip) {
				ips = append(ips, ip)
			}
		}
		if len(ips) == 0 && err == nil {
			err = Destination
		}
	}
	var expires time.Time
	if err != nil {
		ips, err = nil, Reason(err)
		expires = s.now().Add(failureTTL)
	} else if key.bootstrap == (firstHop{}) {
		ttl := unknownTTL
		if answer.TTLKnown {
			ttl = max(0, answer.TTL)
		}
		expires = s.now().Add(ttl)
	}
	s.mu.Lock()
	entry.ips, entry.err, entry.expires, entry.finished = ips, err, expires, true
	close(entry.done)
	s.mu.Unlock()
}

func (s *Session) evict() bool {
	var oldestKey cacheKey
	var oldest time.Time
	for key, entry := range s.entries {
		if entry.finished && !entry.expires.IsZero() && (oldest.IsZero() || entry.expires.Before(oldest)) {
			oldestKey, oldest = key, entry.expires
		}
	}
	if oldest.IsZero() {
		return false
	}
	delete(s.entries, oldestKey)
	return true
}

func (s *Session) forget(refs []lookupRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ref := range refs {
		if s.entries[ref.key] == ref.entry {
			delete(s.entries, ref.key)
		}
	}
}

func inFamily(ip netip.Addr, family Family) bool {
	return family == AnyFamily || family == IPv4 && ip.Is4() || family == IPv6 && ip.Is6()
}

var forbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3ffe::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fc00::/18"), // Engine fake-IP range.
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")
var globalIPv6 = netip.MustParsePrefix("2000::/3")
var nat64IPv6 = netip.MustParsePrefix("64:ff9b::/96")

// AllowedAddress admits what is public. local admits loopback and private
// addresses too.
func AllowedAddress(ip netip.Addr, local bool) bool {
	return allowedForScope(ip, local, false)
}

// HoldsPublicIPv4: some address of prefix is public. The ranges that are not
// have no public one between their ends, and none reaches a prefix of 3 bits.
func HoldsPublicIPv4(prefix netip.Prefix) bool {
	if !prefix.Addr().Is4() {
		return false
	}
	first := prefix.Masked().Addr()
	last := binary.BigEndian.AppendUint32(nil, binary.BigEndian.Uint32(first.AsSlice())|uint32(1<<(32-prefix.Bits())-1))
	return prefix.Bits() <= 3 || AllowedAddress(first, false) || AllowedAddress(netip.AddrFrom4([4]byte(last)), false)
}

func allowedForScope(ip netip.Addr, local, server bool) bool {
	ip = ip.Unmap()
	if ip.Zone() != "" {
		return false
	}
	if nat64IPv6.Contains(ip) {
		embedded := ip.As16()
		return allowedForScope(netip.AddrFrom4([4]byte(embedded[12:])), false, false)
	}
	if sharedAddressSpace.Contains(ip) {
		return server
	}
	for _, prefix := range forbidden {
		if prefix.Contains(ip) {
			return false
		}
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return local || server
	}
	return ip.IsGlobalUnicast() && (ip.Is4() || globalIPv6.Contains(ip))
}

func preferredError(err, other error) error {
	if err == nil || other != nil && (Reason(err) == Destination || Reason(other) == Unavailable) {
		return other
	}
	return err
}
