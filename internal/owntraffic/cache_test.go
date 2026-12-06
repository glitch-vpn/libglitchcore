package owntraffic

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testIP1 = netip.MustParseAddr("3000::1")
	testIP2 = netip.MustParseAddr("3000::2")
)

func TestSessionCacheSeparatesPathResolverTrustAndFamily(t *testing.T) {
	session := NewSession()
	t.Cleanup(session.Close)
	now := time.Unix(100, 0)
	session.now = func() time.Time { return now }
	var calls atomic.Int32
	path := Path{ID: "exitA", ResolverID: "dnsA", Lookup: func(_ context.Context, name string, family Family) (Answers, error) {
		calls.Add(1)
		if name != "origin.test" {
			t.Errorf("query = %s", name)
		}
		address := testIP1
		if family == IPv4 {
			address = netip.MustParseAddr("10.0.0.3")
		}
		return Answers{Addresses: []netip.Addr{address}, TTL: time.Second, TTLKnown: true}, nil
	}}
	scope := Scope{Owner: "ownerA"}
	resolve := func(host string, fam Family) {
		t.Helper()
		got, err := session.Resolve(t.Context(), path, scope, host, fam)
		if err != nil || got.Name != host {
			t.Fatalf("resolve %q = %+v, %v", host, got, err)
		}
		got.Addresses[0] = netip.Addr{}
	}
	resolve("Origin.TEST.", IPv6)
	resolve("origin.test", IPv6)
	if calls.Load() != 1 {
		t.Fatal("equivalent names missed the cache")
	}
	path.ID = "exitB"
	resolve("origin.test", IPv6)
	path.ResolverID = "dnsB"
	resolve("origin.test", IPv6)
	scope.Owner = "ownerB"
	resolve("origin.test", IPv6)
	scope.AllowLocal = true
	resolve("origin.test", IPv6)
	resolve("origin.test", IPv4)
	now = now.Add(time.Second)
	resolve("origin.test", IPv6)
	if calls.Load() != 7 {
		t.Fatalf("queries = %d", calls.Load())
	}
}

func TestSessionCoalescesLookupsAndRetiresLateAnswers(t *testing.T) {
	session := NewSession()
	scope := Scope{Owner: "owner"}
	started, answer, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	path := Path{ID: "oldNetwork", Lookup: func(ctx context.Context, _ string, _ Family) (Answers, error) {
		if calls.Add(1) == 1 {
			close(started)
			defer close(finished)
		}
		<-answer
		if ctx.Err() == nil {
			t.Error("lookup was still authorized after retirement")
		}
		return Answers{Addresses: []netip.Addr{testIP1}}, nil
	}}
	sendAnswer := sync.OnceFunc(func() { close(answer) })
	defer sendAnswer()
	defer session.Close()
	var workers sync.WaitGroup
	for range 12 {
		workers.Go(func() {
			if _, err := session.Resolve(t.Context(), path, scope, "origin.test", IPv6); err != Stale {
				t.Errorf("late lookup = %v", err)
			}
		})
	}
	<-started
	deadline := time.Now().Add(2 * time.Second)
	for {
		session.mu.Lock()
		waiters := 0
		for _, entry := range session.entries {
			waiters += entry.waiters
		}
		session.mu.Unlock()
		if waiters == 12 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cache tracked %d of 12 concurrent waiters", waiters)
		}
		time.Sleep(time.Millisecond)
	}
	session.Close()
	workers.Wait()
	if calls.Load() != 1 {
		t.Fatalf("coalesced queries = %d", calls.Load())
	}
	sendAnswer()
	<-finished
	next := NewSession()
	defer next.Close()
	path.ID = "newNetwork"
	path.Lookup = func(context.Context, string, Family) (Answers, error) {
		return Answers{Addresses: []netip.Addr{testIP2}}, nil
	}
	resolved, err := next.Resolve(t.Context(), path, scope, "origin.test", IPv6)
	if err != nil || !reflect.DeepEqual(resolved.Addresses, []netip.Addr{testIP2}) {
		t.Fatalf("new generation lookup = %+v, %v", resolved, err)
	}
}

func TestSessionTriesCheckedAddressesThenRefreshesOnTheSamePath(t *testing.T) {
	session := NewSession()
	defer session.Close()
	scope := Scope{Owner: "owner"}
	lookups := 0
	var tried []string
	path := Path{ID: "exit", Lookup: func(context.Context, string, Family) (Answers, error) {
		lookups++
		if lookups == 1 {
			return Answers{Addresses: []netip.Addr{testIP1, testIP2}}, nil
		}
		return Answers{Addresses: []netip.Addr{testIP2}}, nil
	}, Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		tried = append(tried, addr)
		return nil, Unavailable
	}}
	if _, err := session.Dial(t.Context(), path, scope, "tcp6", "origin.test:443"); err != Unavailable {
		t.Fatalf("dial = %v", err)
	}
	if lookups != 2 || !reflect.DeepEqual(tried, []string{"[3000::1]:443", "[3000::2]:443", "[3000::2]:443"}) {
		t.Fatalf("queries = %d, dials = %v", lookups, tried)
	}
	path.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, Identity }
	if _, err := session.Dial(t.Context(), path, scope, "tcp6", "origin.test:443"); err != Identity || lookups != 2 {
		t.Fatalf("identity mismatch caused a retry, queries = %d, error = %v", lookups, err)
	}
	path.Lookup = func(context.Context, string, Family) (Answers, error) {
		t.Error("literal destination triggered DNS")
		return Answers{}, Destination
	}
	if _, err := session.Resolve(t.Context(), path, scope, "3000::1", IPv6); err != nil {
		t.Fatal(err)
	}
}

func TestTemporaryFailureExpiresAndMixedAnswerIsRejected(t *testing.T) {
	session := NewSession()
	defer session.Close()
	now := time.Unix(100, 0)
	session.now = func() time.Time { return now }
	var calls atomic.Int32
	path := Path{ID: "path", Lookup: func(context.Context, string, Family) (Answers, error) {
		if calls.Add(1) == 1 {
			return Answers{}, Offline
		}
		return Answers{Addresses: []netip.Addr{testIP1, netip.MustParseAddr("::ffff:127.0.0.1")}}, nil
	}}
	for range 2 {
		if _, err := session.Resolve(t.Context(), path, Scope{}, "origin.test", IPv6); !errors.Is(err, Offline) {
			t.Fatalf("expected temporary failure, got %v", err)
		}
	}
	now = now.Add(failureTTL)
	if got, err := session.Resolve(t.Context(), path, Scope{}, "origin.test", IPv6); err != AddressRejected || len(got.Addresses) != 0 {
		t.Fatalf("mixed answer = %+v, %v", got, err)
	}
}

func TestLocalOriginPermissionIsBoundToItsName(t *testing.T) {
	session := NewSession()
	defer session.Close()
	scope := Scope{Owner: "manual", LocalHost: "own.test"}
	path := Path{ID: "direct", Lookup: func(context.Context, string, Family) (Answers, error) {
		return Answers{Addresses: []netip.Addr{netip.IPv6Loopback()}}, nil
	}}
	if _, err := session.Resolve(t.Context(), path, scope, "OwN.Test.", IPv6); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"redirect.test", "::1"} {
		if _, err := session.Resolve(t.Context(), path, scope, host, IPv6); err != AddressRejected {
			t.Fatalf("unapproved local target %q = %v", host, err)
		}
	}
}

func TestServerScopePermitsPrivateLoopbackAndCGNATWhileOriginRejectsThem(t *testing.T) {
	session := NewSession()
	defer session.Close()
	for i, raw := range []string{"127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.5", "fd00::1", "100.64.1.2"} {
		ip := netip.MustParseAddr(raw)
		if ep, ok, err := ServerLiteralEndpoint(raw); !ok || err != nil || len(ep.Addresses) != 1 || ep.Addresses[0] != ip {
			t.Fatalf("server literal %s = %+v, %v, %v", raw, ep, ok, err)
		}
		family := IPv4
		if ip.Is6() {
			family = IPv6
		}
		path := Path{ID: "direct", Lookup: func(context.Context, string, Family) (Answers, error) {
			return Answers{Addresses: []netip.Addr{ip}}, nil
		}}
		suffix := string(rune('a' + i))
		if _, err := session.Resolve(t.Context(), path, Scope{Owner: "vpn", AllowServer: true}, "srv-"+suffix+".test", family); err != nil {
			t.Fatalf("server name resolving to %s = %v", raw, err)
		}
		if _, err := session.Resolve(t.Context(), path, Scope{Owner: "origin"}, "org-"+suffix+".test", family); err != AddressRejected {
			t.Fatalf("origin name resolving to %s = %v, want AddressRejected", raw, err)
		}
	}
	// Origin with AllowLocal still rejects 100.64.0.0/10.
	cgnatPath := Path{ID: "direct", Lookup: func(context.Context, string, Family) (Answers, error) {
		return Answers{Addresses: []netip.Addr{netip.MustParseAddr("100.64.1.2")}}, nil
	}}
	if _, err := session.Resolve(t.Context(), cgnatPath, Scope{Owner: "origin", AllowLocal: true}, "cgnat.test", IPv4); err != AddressRejected {
		t.Fatalf("local origin accepted 100.64/10: %v", err)
	}
	// Server dials still reject engine fake-IP and link-local ranges.
	for _, bad := range []string{"198.18.0.1", "198.19.0.1", "fc00::1", "169.254.0.1", "fe80::1", "64:ff9b::7f00:1"} {
		if _, ok, err := ServerLiteralEndpoint(bad); !ok || err != AddressRejected {
			t.Fatalf("server literal accepted unsafe %s: ok=%v err=%v", bad, ok, err)
		}
	}
}

func TestResolveCachedLeaderDeadlineFailsJoiningWaitersAndCancelsStuckWork(t *testing.T) {
	session := NewSession()
	defer session.Close()

	// Without a caller deadline, the leader still receives the default 15 s budget.
	var gotBudget time.Duration
	if _, _, _, _, err := session.ResolveCached(t.Context(), "default-budget", "budget.test", func(work context.Context) (Endpoint, func(), error) {
		deadline, ok := work.Deadline()
		if !ok {
			t.Error("ResolveCached leader had no deadline")
		} else {
			gotBudget = time.Until(deadline)
		}
		return Endpoint{Name: "budget.test", Addresses: []netip.Addr{testIP1}}, nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if gotBudget <= 10*time.Second || gotBudget > SetupBudget+time.Second {
		t.Fatalf("default ResolveCached budget = %s, want ~%s", gotBudget, SetupBudget)
	}

	started := make(chan struct{})
	workCanceled := make(chan struct{})
	var calls atomic.Int32
	stuckResolve := func(work context.Context) (Endpoint, func(), error) {
		if calls.Add(1) == 1 {
			close(started)
			<-work.Done()
			close(workCanceled)
			return Endpoint{}, nil, work.Err()
		}
		return Endpoint{Name: "stuck.test", Addresses: []netip.Addr{testIP2}}, nil, nil
	}

	leaderCtx, cancelLeader := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancelLeader()
	leaderErr := make(chan error, 1)
	go func() {
		_, _, _, _, err := session.ResolveCached(leaderCtx, "stuck", "stuck.test", stuckResolve)
		leaderErr <- err
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("leader resolve did not start")
	}

	waiterCtx, cancelWaiter := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelWaiter()
	waiterStart := time.Now()
	_, _, _, _, err := session.ResolveCached(waiterCtx, "stuck", "stuck.test", stuckResolve)
	waiterElapsed := time.Since(waiterStart)
	if !errors.Is(err, Unavailable) {
		t.Fatalf("joining waiter error = %v, want Unavailable", err)
	}
	if waiterElapsed >= 500*time.Millisecond {
		t.Fatalf("joining waiter waited %s instead of failing with the leader's budget", waiterElapsed)
	}
	select {
	case lerr := <-leaderErr:
		if !errors.Is(lerr, Unavailable) {
			t.Fatalf("leader error = %v, want Unavailable", lerr)
		}
	case <-time.After(time.Second):
		t.Fatal("leader did not return after its deadline")
	}
	select {
	case <-workCanceled:
	case <-time.After(time.Second):
		t.Fatal("stuck verification stayed in flight after leader deadline")
	}

	ep, _, _, _, err := session.ResolveCached(t.Context(), "stuck", "stuck.test", stuckResolve)
	if err != nil || !reflect.DeepEqual(ep.Addresses, []netip.Addr{testIP2}) || calls.Load() != 2 {
		t.Fatalf("fresh resolve after failed leader = %+v, %v, calls=%d", ep, err, calls.Load())
	}
}

func TestResolveCachedRejectsOnlyTheJoiningCaller(t *testing.T) {
	s := NewSession()
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	started := make(chan (<-chan struct{}), 1)
	release := make(chan struct{})
	const host = "entry.test"
	resolve := func(work context.Context, id <-chan struct{}) (Endpoint, func(), error) {
		started <- id
		select {
		case <-release:
			return Endpoint{Name: host, Addresses: []netip.Addr{testIP1}}, nil, nil
		case <-work.Done():
			return Endpoint{}, nil, work.Err()
		}
	}
	leader := make(chan error, 1)
	go func() {
		_, _, _, _, err := s.ResolveCachedWithJoinCheck(ctx, host, host, nil, resolve)
		leader <- err
	}()
	var id <-chan struct{}
	select {
	case id = <-started:
	case <-ctx.Done():
		t.Fatal("lookup did not start")
	}
	unexpectedResolve := func(context.Context, <-chan struct{}) (Endpoint, func(), error) {
		t.Error("joining caller started its own lookup")
		return Endpoint{}, nil, Destination
	}
	if _, _, _, _, err := s.ResolveCachedWithJoinCheck(ctx, host, host, func(joined <-chan struct{}) error {
		if joined != id {
			t.Error("rejected join saw a different lookup")
		}
		return Unsupported
	}, unexpectedResolve); !errors.Is(err, Unsupported) {
		t.Fatalf("rejected join = %v, want Unsupported", err)
	}
	ep, _, _, _, err := s.ResolveCachedWithJoinCheck(ctx, host, host, func(joined <-chan struct{}) error {
		if joined != id {
			t.Error("successful join saw a different lookup")
		}
		close(release)
		return nil
	}, unexpectedResolve)
	if err != nil || !reflect.DeepEqual(ep.Addresses, []netip.Addr{testIP1}) {
		t.Fatalf("successful join = %+v, %v", ep, err)
	}
	if err := <-leader; err != nil {
		t.Fatalf("leader was affected by a rejected join: %v", err)
	}
}

func TestResolveCachedLeaderGivesUpWhenLookupIgnoresCancellation(t *testing.T) {
	session := NewSession()
	defer session.Close()

	started := make(chan struct{})
	unblock := make(chan struct{})
	lateReleased := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-unblock:
		default:
			close(unblock)
		}
	})
	var calls atomic.Int32
	resolve := func(context.Context) (Endpoint, func(), error) {
		if calls.Add(1) == 1 {
			close(started)
			<-unblock // deliberately ignores work.Done()
			return Endpoint{Name: "stuck.test", Addresses: []netip.Addr{testIP1}}, func() { close(lateReleased) }, nil
		}
		return Endpoint{Name: "stuck.test", Addresses: []netip.Addr{testIP2}}, nil, nil
	}

	leaderCtx, cancelLeader := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancelLeader()
	leaderErr := make(chan error, 1)
	go func() {
		_, _, _, _, err := session.ResolveCached(leaderCtx, "ignore-cancel", "stuck.test", resolve)
		leaderErr <- err
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("leader did not start")
	}

	waiterCtx, cancelWaiter := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelWaiter()
	waiterStart := time.Now()
	_, _, _, _, err := session.ResolveCached(waiterCtx, "ignore-cancel", "stuck.test", resolve)
	if !errors.Is(err, Unavailable) {
		t.Fatalf("waiter error = %v, want Unavailable", err)
	}
	if elapsed := time.Since(waiterStart); elapsed >= 500*time.Millisecond {
		t.Fatalf("waiter waited %s on lookup ignoring cancellation", elapsed)
	}
	select {
	case lerr := <-leaderErr:
		if !errors.Is(lerr, Unavailable) {
			t.Fatalf("leader error = %v, want Unavailable", lerr)
		}
	case <-time.After(time.Second):
		t.Fatal("leader did not return after its deadline")
	}

	// Entry must have left the map so a new caller starts afresh while the stuck lookup is still blocked.
	ep, _, _, _, err := session.ResolveCached(t.Context(), "ignore-cancel", "stuck.test", resolve)
	if err != nil || !reflect.DeepEqual(ep.Addresses, []netip.Addr{testIP2}) || calls.Load() != 2 {
		t.Fatalf("fresh caller after stuck leader = %+v, %v, calls=%d", ep, err, calls.Load())
	}

	close(unblock)
	select {
	case <-lateReleased:
	case <-time.After(time.Second):
		t.Fatal("late release callback from abandoned lookup was not called")
	}
}
