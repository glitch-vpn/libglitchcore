package owntraffic

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAutoSkipsLiteralDNSAndTriesTheNextUnresolvedName(t *testing.T) {
	session := NewSession()
	defer session.Close()
	var queries, attempted []string
	backend := Backend{
		CandidateHost: func(c Candidate) (string, error) { return c.Link, nil },
		Physical: func(context.Context) (Path, error) {
			return Path{ID: "physical", Dial: (&net.Dialer{}).DialContext,
				Lookup: func(_ context.Context, host string, family Family) (Answers, error) {
					if family == IPv4 {
						return Answers{}, Destination
					}
					queries = append(queries, host)
					if host == "second.test" {
						return Answers{Addresses: []netip.Addr{testIP2}}, nil
					}
					return Answers{}, Destination
				}}, nil
		},
		Server: func(_ context.Context, _ *Session, _ Policy, c Candidate, previous Path, endpoint Endpoint) (Path, error) {
			attempted = append(attempted, c.Link)
			if endpoint.Name != c.Link || previous.ID != "physical" {
				t.Fatalf("candidate identity or its carrier changed: %+v", endpoint)
			}
			if c.Link == "second.test" {
				return Path{ID: "chosen", Dial: previous.Dial}, nil
			}
			return Path{}, Unavailable
		},
	}
	policy := Policy{Version: Version, Revision: 1, Scope: "pool", Kind: Server, SystemDNS: true,
		Candidates: []Candidate{{Engine: "xray", Link: "first.test"}, {Engine: "mihomo", Link: "second.test"}, {Engine: "xray", Link: "3000::1"}}}
	path, err := backend.Open(t.Context(), session, policy)
	if err != nil || path.ID != "chosen" || !slices.Equal(queries, []string{"first.test", "second.test"}) ||
		!slices.Equal(attempted, []string{"3000::1", "second.test"}) {
		t.Fatalf("path = %q, error = %v, DNS = %v, candidates = %v", path.ID, err, queries, attempted)
	}
	release(path)
}

func TestMissingOrOfflineRouteDoesNotFallBack(t *testing.T) {
	session := NewSession()
	defer session.Close()
	policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: UnavailableWay, Reason: MissingSelection}
	backend := Backend{Physical: func(context.Context) (Path, error) {
		t.Error("missing route touched the network")
		return Path{}, Offline
	}}
	if _, err := backend.Open(t.Context(), session, policy); err != MissingSelection {
		t.Fatalf("missing route = %v", err)
	}
	policy.Kind, policy.Reason = PhysicalDirect, ""
	backend.Physical = func(context.Context) (Path, error) { return Path{}, Offline }
	if _, err := backend.Open(t.Context(), session, policy); err != Offline {
		t.Fatalf("offline Direct = %v", err)
	}
}

func TestEstablishedServerKeepsItsProvenFirstHopForGeneration(t *testing.T) {
	session := NewSession()
	defer session.Close()
	now := time.Unix(100, 0)
	session.now = func() time.Time { return now }
	var queries atomic.Int32
	var checked Endpoint
	backend := Backend{
		CandidateHost: func(c Candidate) (string, error) { return c.Link, nil },
		Physical: func(context.Context) (Path, error) {
			return Path{ID: "physical", Dial: (&net.Dialer{}).DialContext, Lookup: func(_ context.Context, host string, family Family) (Answers, error) {
				queries.Add(1)
				if host != "anchor.test" {
					t.Error("an established generation bootstrapped an unrelated name")
				}
				if family == IPv4 {
					return Answers{}, Destination
				}
				ip := testIP1
				if now.After(time.Unix(100, 0)) {
					ip = testIP2
				}
				return Answers{Addresses: []netip.Addr{ip}, TTLKnown: true, TTL: 0}, nil
			}}, nil
		},
		Server: func(_ context.Context, _ *Session, _ Policy, _ Candidate, previous Path, endpoint Endpoint) (Path, error) {
			checked = endpoint
			if !slices.Equal(endpoint.Addresses, []netip.Addr{testIP1}) {
				t.Errorf("first hop changed within the generation: %v", endpoint.Addresses)
			}
			return Path{ID: "exit", Dial: previous.Dial}, nil
		},
	}
	policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: Server, SystemDNS: true,
		Candidates: []Candidate{{Engine: "xray", Link: "anchor.test"}}}
	path, err := backend.Open(t.Context(), session, policy)
	if err != nil {
		t.Fatal(err)
	}
	release(path)
	now = now.Add(2 * time.Second)
	path, err = backend.Open(t.Context(), session, policy)
	if err != nil {
		t.Fatalf("proven first-hop reuse = %v", err)
	}
	release(path)
	if ep, err := session.CurrentEndpoint(t.Context(), checked); err != nil || !slices.Equal(ep.Addresses, []netip.Addr{testIP1}) {
		t.Fatalf("CurrentEndpoint after TTL expiry = %v, %v", ep.Addresses, err)
	}
	if ep, err := session.RetryEndpoint(t.Context(), checked); err != nil || !slices.Equal(ep.Addresses, []netip.Addr{testIP1}) {
		t.Fatalf("RetryEndpoint on first hop = %v, %v", ep.Addresses, err)
	}
	if queries.Load() != 2 {
		t.Fatalf("physical queries in generation = %d, want 2", queries.Load())
	}
	policy.Candidates[0].Link = "unrelated.test"
	if _, err := backend.Open(t.Context(), session, policy); err != NoEligibleRoute {
		t.Fatalf("unrelated name without an in-path resolver = %v", err)
	}
}

func TestStoppedLenderDoesNotBlockBootstrap(t *testing.T) {
	session := NewSession()
	defer session.Close()
	dial := (&net.Dialer{}).DialContext
	lending := true
	backend := Backend{
		ActiveServer: func(context.Context, Policy) (Path, bool) {
			return Path{ID: "borrowed", Dial: dial}, lending
		},
		Physical: func(context.Context) (Path, error) {
			return Path{ID: "physical", Dial: dial, Lookup: func(_ context.Context, _ string, family Family) (Answers, error) {
				if family == IPv4 {
					return Answers{}, Destination
				}
				return Answers{Addresses: []netip.Addr{testIP1}}, nil
			}}, nil
		},
		CandidateHost: func(c Candidate) (string, error) { return c.Link, nil },
		Server: func(_ context.Context, _ *Session, _ Policy, _ Candidate, _ Path, endpoint Endpoint) (Path, error) {
			if !slices.Equal(endpoint.Addresses, []netip.Addr{testIP1}) {
				t.Fatalf("checked addresses = %v", endpoint.Addresses)
			}
			return Path{ID: "new", Dial: dial}, nil
		},
	}
	p := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: Server, SystemDNS: true,
		Candidates: []Candidate{{Engine: "xray", Link: "seed.test"}}}
	lent, err := backend.Open(t.Context(), session, p)
	if err != nil || lent.ID != "borrowed" {
		t.Fatalf("borrowed path = %q, %v", lent.ID, err)
	}
	release(lent)
	lending = false
	p.Scope = "another"
	p.Candidates = []Candidate{{Engine: "xray", Link: "chosen.test"}}
	fresh, err := backend.Open(t.Context(), session, p)
	if err != nil || fresh.ID != "new" {
		t.Fatalf("replacement path = %q, %v", fresh.ID, err)
	}
	release(fresh)
}

func TestIdleSeedWithoutResolverIsNotReopened(t *testing.T) {
	session := NewSession()
	defer session.Close()
	dial := (&net.Dialer{}).DialContext
	starts := 0
	backend := Backend{
		Physical: func(context.Context) (Path, error) {
			return Path{ID: "physical", Dial: dial}, nil
		},
		CandidateHost: func(c Candidate) (string, error) { return c.Link, nil },
		Server: func(context.Context, *Session, Policy, Candidate, Path, Endpoint) (Path, error) {
			starts++
			return Path{ID: "seed", Dial: dial}, nil
		},
	}
	p := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: Server,
		Candidates: []Candidate{{Engine: "xray", Link: testIP1.String()}}}
	seed, err := backend.Open(t.Context(), session, p)
	if err != nil {
		t.Fatal(err)
	}
	release(seed)
	p.Candidates = []Candidate{{Engine: "xray", Link: "chosen.test"}}
	for range 2 {
		if _, err := backend.Open(t.Context(), session, p); err != NoEligibleRoute {
			t.Fatalf("candidate without DNS = %v", err)
		}
	}
	if starts != 1 {
		t.Fatalf("seed started %d times, want 1", starts)
	}
}

func TestRoutedEndpointRefreshRetainsOnlyItsOriginalResolver(t *testing.T) {
	session := NewSession()
	defer session.Close()
	now := time.Unix(100, 0)
	session.now = func() time.Time { return now }
	dial := (&net.Dialer{}).DialContext
	closed := make(chan struct{})
	var checked Endpoint
	backend := Backend{
		Physical: func(context.Context) (Path, error) {
			return Path{ID: "physical", Dial: dial, Lookup: func(context.Context, string, Family) (Answers, error) {
				t.Error("redial fell back to the physical resolver")
				return Answers{}, Destination
			}}, nil
		},
		CandidateHost: func(c Candidate) (string, error) { return c.Link, nil },
		Server: func(_ context.Context, _ *Session, _ Policy, c Candidate, _ Path, endpoint Endpoint) (Path, error) {
			if c.Link == "chosen.test" {
				checked = endpoint
				return Path{ID: "chosen", Dial: dial}, nil
			}
			return Path{ID: "seed", Dial: dial, ResolverID: "routed", Release: func() { close(closed) },
				Lookup: func(_ context.Context, name string, family Family) (Answers, error) {
					if name != "chosen.test" {
						t.Errorf("routed resolver asked for %q", name)
					}
					select {
					case <-closed:
						t.Error("routed resolver used after release")
					default:
					}
					if family == IPv4 {
						return Answers{}, Destination
					}
					answer := testIP1
					if now.After(time.Unix(100, 0)) {
						answer = testIP2
					}
					return Answers{Addresses: []netip.Addr{answer}, TTLKnown: true, TTL: time.Second}, nil
				}}, nil
		},
	}
	p := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: Server,
		Candidates: []Candidate{{Engine: "xray", Link: testIP1.String()}}}
	seed, err := backend.Open(t.Context(), session, p)
	if err != nil {
		t.Fatal(err)
	}
	p.Candidates = []Candidate{{Engine: "xray", Link: "chosen.test"}}
	chosen, err := backend.Open(t.Context(), session, p)
	if err != nil {
		t.Fatal(err)
	}
	defer release(chosen)
	if endpoint, ok := chosen.ServerEndpoint(p.Candidates[0], "chosen.test"); !ok || !slices.Equal(endpoint.Addresses, checked.Addresses) {
		t.Fatalf("checked server endpoint = %v, %v", endpoint.Addresses, ok)
	}
	release(seed)
	now = now.Add(2 * time.Second)
	refreshed, err := session.CurrentEndpoint(t.Context(), checked)
	if err != nil || !slices.Equal(refreshed.Addresses, []netip.Addr{testIP2}) {
		t.Fatalf("refreshed endpoint = %v, %v", refreshed.Addresses, err)
	}
	release(chosen)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("carrier outlived its last dependent route")
	}
}

func TestServerReplacementsDoNotKeepRetiredCarriersAlive(t *testing.T) {
	session := NewSession()
	defer session.Close()
	dial := (&net.Dialer{}).DialContext
	seedHost := testIP1.String()
	closed := make(chan string, 4)
	backend := Backend{
		Physical: func(context.Context) (Path, error) {
			return Path{ID: "physical", Dial: dial}, nil
		},
		CandidateHost: func(c Candidate) (string, error) { return c.Link, nil },
		Server: func(_ context.Context, _ *Session, _ Policy, c Candidate, _ Path, _ Endpoint) (Path, error) {
			return Path{ID: c.Link, Dial: dial, ResolverID: c.Link, Release: func() { closed <- c.Link },
				Lookup: func(_ context.Context, _ string, family Family) (Answers, error) {
					if c.Link != seedHost {
						t.Errorf("replacement %q used as a resolver", c.Link)
					}
					if family == IPv4 {
						return Answers{}, Destination
					}
					return Answers{Addresses: []netip.Addr{testIP2}}, nil
				}}, nil
		},
	}
	open := func(host string) Path {
		t.Helper()
		p := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: Server,
			Candidates: []Candidate{{Engine: "xray", Link: host}}}
		path, err := backend.Open(t.Context(), session, p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { release(path) })
		return path
	}
	seed := open(seedHost)
	a := open("a.test")
	release(seed)
	expectClose := func(want string) {
		t.Helper()
		select {
		case got := <-closed:
			if got != want {
				t.Fatalf("closed %q, want %q", got, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("%q did not close", want)
		}
	}
	b := open("b.test")
	release(a)
	expectClose("a.test")
	c := open("c.test")
	release(b)
	expectClose("b.test")
	release(c)
	expectClose("c.test")
	expectClose(seedHost)
}

func TestAnotherScopeResolvesItsCandidateThroughTheEstablishedServer(t *testing.T) {
	for _, test := range []struct {
		name   string
		closed bool
		active bool
	}{
		{name: "live relay"},
		{name: "closed relay", closed: true},
		{name: "active tunnel", active: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := NewSession()
			defer session.Close()
			var seeds, physicalQueries, routedQueries atomic.Int32
			var triedLiteral bool
			routedLookup := func(_ context.Context, name string, family Family) (Answers, error) {
				if name != "chosen.test" {
					t.Errorf("routed DNS asked for %s", name)
				}
				routedQueries.Add(1)
				if family == IPv4 {
					return Answers{}, Destination
				}
				return Answers{Addresses: []netip.Addr{testIP2}}, nil
			}
			backend := Backend{
				ActiveServer: func(_ context.Context, p Policy) (Path, bool) {
					if test.active && p.Scope == "first" {
						return Path{ID: "seed", Dial: (&net.Dialer{}).DialContext, Lookup: routedLookup}, true
					}
					return Path{}, false
				},
				CandidateHost: func(candidate Candidate) (string, error) { return candidate.Link, nil },
				Physical: func(context.Context) (Path, error) {
					return Path{ID: "physical", Dial: (&net.Dialer{}).DialContext,
						Lookup: func(_ context.Context, name string, family Family) (Answers, error) {
							physicalQueries.Add(1)
							if name != "seed.test" {
								t.Errorf("physical DNS asked for %s", name)
							}
							if family == IPv4 {
								return Answers{}, Destination
							}
							return Answers{Addresses: []netip.Addr{testIP1}}, nil
						}}, nil
				},
				Server: func(_ context.Context, _ *Session, _ Policy, candidate Candidate, previous Path, endpoint Endpoint) (Path, error) {
					if previous.ID != "physical" || endpoint.Name != candidate.Link {
						t.Errorf("server setup did not retain the first-hop transport and identity")
					}
					switch candidate.Link {
					case "3000::3":
						triedLiteral = true
						return Path{}, Unavailable
					case "seed.test":
						seeds.Add(1)
						return Path{ID: "seed", Dial: previous.Dial, Lookup: routedLookup}, nil
					}
					if !slices.Equal(endpoint.Addresses, []netip.Addr{testIP2}) {
						t.Errorf("chosen server endpoints = %v", endpoint.Addresses)
					}
					return Path{ID: "chosen", Dial: previous.Dial}, nil
				},
			}
			policy := Policy{Version: Version, Revision: 1, Scope: "first", Kind: Server, SystemDNS: true,
				Candidates: []Candidate{{Engine: "xray", Link: "seed.test"}}}
			seed, err := backend.Open(t.Context(), session, policy)
			if err != nil {
				t.Fatal(err)
			}
			defer release(seed)
			if test.closed {
				release(seed)
			}
			policy.Scope = "second"
			policy.Candidates = []Candidate{{Engine: "xray", Link: "chosen.test"}, {Engine: "xray", Link: "3000::3"}}
			if test.active {
				physical, err := backend.Physical(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := policy.ResolveFirstHop(t.Context(), session, physical, policy.Candidates[0], "chosen.test"); err != BootstrapRefused {
					t.Fatalf("active tunnel allowed a new physical seed: %v", err)
				}
			}
			chosen, err := backend.Open(t.Context(), session, policy)
			if err != nil {
				t.Fatal(err)
			}
			defer release(chosen)
			wantSeeds, wantPhysicalQueries := int32(1), int32(2)
			if test.closed {
				wantSeeds++
			}
			if test.active {
				wantSeeds, wantPhysicalQueries = 0, 0
			}
			if chosen.ID != "chosen" || !triedLiteral || seeds.Load() != wantSeeds || physicalQueries.Load() != wantPhysicalQueries || routedQueries.Load() != 2 {
				t.Fatalf("route = %s, tried literal = %t, seed opens = %d, physical queries = %d, routed queries = %d",
					chosen.ID, triedLiteral, seeds.Load(), physicalQueries.Load(), routedQueries.Load())
			}
		})
	}
}

func TestLiveSessionDeadlinesReportUnavailable(t *testing.T) {
	session := NewSession()
	defer session.Close()
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	path := Path{ID: "fixture", Dial: (&net.Dialer{}).DialContext}
	policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: PhysicalDirect}
	backend := Backend{Physical: func(context.Context) (Path, error) { return path, nil }}
	if _, err := backend.Open(ctx, session, policy); err != Unavailable {
		t.Errorf("open deadline = %v", err)
	}
	if _, err := session.Resolve(ctx, path, Scope{}, "3000::1", AnyFamily); err != Unavailable {
		t.Errorf("lookup deadline = %v", err)
	}
	if _, err := session.Dial(ctx, path, Scope{}, "tcp", "[3000::1]:443"); err != Unavailable {
		t.Errorf("dial deadline = %v", err)
	}
	path.Lookup = func(context.Context, string, Family) (Answers, error) { return Answers{}, context.DeadlineExceeded }
	if _, err := session.Resolve(t.Context(), path, Scope{}, "fixture.test", AnyFamily); err != Unavailable {
		t.Errorf("resolver timeout = %v", err)
	}
	session.Close()
	if _, err := backend.Open(ctx, session, policy); err != Stale {
		t.Errorf("retired generation = %v", err)
	}
}

func TestDNS64CanUseSafeIPv6WhenIPv4IsRefused(t *testing.T) {
	session := NewSession()
	defer session.Close()
	synthesized := netip.AddrFrom16([16]byte{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 3, 10})
	path := Path{ID: "fixture", Lookup: func(_ context.Context, _ string, family Family) (Answers, error) {
		if family == IPv4 {
			return Answers{Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, nil
		}
		return Answers{Addresses: []netip.Addr{synthesized}}, nil
	}}
	endpoint, err := session.Resolve(t.Context(), path, Scope{}, "fixture.test", AnyFamily)
	if err != nil || !slices.Equal(endpoint.Addresses, []netip.Addr{synthesized}) {
		t.Fatalf("DNS64 endpoint = %v, %v", endpoint.Addresses, err)
	}
}

func TestNamedDirectResolverRejectsLocalAnswersAndRefreshesAllCheckedAddresses(t *testing.T) {
	session := NewSession()
	defer session.Close()
	now := time.Unix(100, 0)
	session.now = func() time.Time { return now }
	addresses := []netip.Addr{netip.MustParseAddr("::1")}
	var tried []string
	var blackhole bool
	physical := Path{ID: "physical", ResolverID: "system",
		Lookup: func(_ context.Context, name string, family Family) (Answers, error) {
			if name != "resolver.test" {
				t.Errorf("physical DNS queried %s", name)
			}
			if family == IPv4 {
				return Answers{}, Destination
			}
			return Answers{Addresses: addresses, TTLKnown: true, TTL: time.Second}, nil
		},
		Dial: func(ctx context.Context, _, address string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			tried = append(tried, address)
			if blackhole && address == "[3000::1]:853" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, Unavailable
		}}
	policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: PhysicalDirect,
		DNS: &DNS{Transport: "dot", Address: "resolver.test:853", TLSName: "resolver.test"}}
	path, err := (Backend{Physical: func(context.Context) (Path, error) { return physical, nil }}).Open(t.Context(), session, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer release(path)
	if _, err := path.Lookup(t.Context(), "origin.test", IPv6); err != AddressRejected || len(tried) != 0 {
		t.Fatalf("local named resolver dispatched a dial: %v, %v", tried, err)
	}
	now = now.Add(time.Second)
	addresses = []netip.Addr{testIP1, testIP2}
	if _, err := path.Lookup(t.Context(), "origin.test", IPv6); err != Unavailable ||
		!slices.Equal(tried, []string{"[3000::1]:853", "[3000::2]:853"}) {
		t.Fatalf("failed to try both checked resolver IPs: %v, %v", tried, err)
	}
	now = now.Add(time.Second)
	addresses = []netip.Addr{testIP2}
	if _, err := path.Lookup(t.Context(), "other-origin.test", IPv6); err != Unavailable || len(tried) != 3 || tried[2] != "[3000::2]:853" {
		t.Fatalf("resolver TTL did not refresh: %v, %v", tried, err)
	}
	now = now.Add(time.Second)
	addresses, blackhole = []netip.Addr{testIP1, testIP2}, true
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	if _, err := path.Lookup(ctx, "origin.test", IPv6); err != Unavailable ||
		!slices.Equal(tried[3:], []string{"[3000::1]:853", "[3000::2]:853"}) {
		t.Fatalf("first resolver consumed the entire lookup budget: %v, %v", tried, err)
	}
}

func TestServerPolicyDNSUsesTheSelectedServerPath(t *testing.T) {
	for _, active := range []bool{false, true} {
		session := NewSession()
		policy := Policy{Version: Version, Revision: 4, Scope: "owner", Kind: Server,
			DNS:        &DNS{Transport: "doh", Address: "[3000::2]:443", TLSName: "resolver.test"},
			Candidates: []Candidate{{Engine: "xray", Link: "fixture"}}}
		var queried bool
		server := Path{ID: "selected", Dial: func(_ context.Context, _, address string) (net.Conn, error) {
			queried = address == "[3000::2]:443"
			return nil, Unavailable
		}}
		backend := Backend{
			ActiveServer:  func(context.Context, Policy) (Path, bool) { return server, active },
			CandidateHost: func(Candidate) (string, error) { return "3000::1", nil },
			Physical: func(context.Context) (Path, error) {
				return Path{ID: "physical", Dial: func(context.Context, string, string) (net.Conn, error) {
					t.Error("routed DNS took the physical path")
					return nil, Unavailable
				}}, nil
			},
			Server: func(_ context.Context, _ *Session, got Policy, _ Candidate, _ Path, _ Endpoint) (Path, error) {
				if got.DNS == nil || *got.DNS != *policy.DNS || got.Revision != policy.Revision {
					t.Errorf("adapter missed DNS policy or revision: %+v", got)
				}
				return server, nil
			},
		}
		path, err := backend.Open(t.Context(), session, policy)
		if err != nil || path.Lookup == nil || path.ResolverID == "" {
			t.Fatalf("server DNS unbound: %v, %v", path.ResolverID, err)
		}
		if _, err := path.Lookup(t.Context(), "origin.test", IPv6); err != Unavailable || !queried {
			t.Fatalf("routed DNS = %v, queried = %t", err, queried)
		}
		release(path)
		session.Close()
	}
}

func TestNamedServerDNSRetainsCarrierDuringCanceledLookup(t *testing.T) {
	for _, mode := range []string{"active", "standalone"} {
		t.Run(mode, func(t *testing.T) {
			session := NewSession()
			defer session.Close()
			started, canceled, finish := make(chan struct{}), make(chan struct{}), make(chan struct{})
			stopped, released := make(chan struct{}), make(chan struct{})
			finishLookup := sync.OnceFunc(func() { close(finish) })
			defer finishLookup()
			carrier := Path{
				ID: "carrier",
				Lookup: func(ctx context.Context, _ string, family Family) (Answers, error) {
					if family == IPv4 {
						return Answers{}, Destination
					}
					select {
					case <-stopped:
						t.Error("carrier lookup started again after release")
						return Answers{}, Stale
					default:
					}
					close(started)
					defer close(stopped)
					<-ctx.Done()
					close(canceled)
					<-finish
					return Answers{}, ctx.Err()
				},
				Dial: func(context.Context, string, string) (net.Conn, error) {
					t.Error("canceled DNS lookup opened a connection")
					return nil, Unavailable
				},
				Release: func() {
					select {
					case <-stopped:
					default:
						t.Error("carrier released with its DNS lookup still running")
					}
					close(released)
				},
			}
			backend := Backend{
				ActiveServer:  func(context.Context, Policy) (Path, bool) { return carrier, mode == "active" },
				CandidateHost: func(Candidate) (string, error) { return "3000::1", nil },
				Physical: func(context.Context) (Path, error) {
					return Path{ID: "physical", Dial: (&net.Dialer{}).DialContext}, nil
				},
				Server: func(context.Context, *Session, Policy, Candidate, Path, Endpoint) (Path, error) {
					return carrier, nil
				},
			}
			policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: Server,
				DNS:        &DNS{Transport: "dot", Address: "resolver.test:853", TLSName: "resolver.test"},
				Candidates: []Candidate{{Engine: "xray", Link: "fixture"}}}
			testCtx, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()
			path, err := backend.Open(testCtx, session, policy)
			if err != nil {
				t.Fatal(err)
			}
			defer path.Release()
			lookupCtx, cancel := context.WithCancel(testCtx)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				_, err := path.Lookup(lookupCtx, "origin.test", IPv6)
				result <- err
			}()
			wait := func(done <-chan struct{}, what string) {
				t.Helper()
				select {
				case <-done:
				case <-testCtx.Done():
					t.Fatalf("timed out waiting for %s", what)
				}
			}
			wait(started, "carrier DNS start")
			cancel()
			select {
			case err := <-result:
				if err != Stale {
					t.Fatalf("canceled lookup = %v", err)
				}
			case <-testCtx.Done():
				t.Fatal("canceled lookup did not return")
			}
			wait(canceled, "carrier DNS cancellation")
			path.Release()
			select {
			case <-released:
				t.Fatal("release did not wait for the carrier lookup to stop")
			default:
			}
			finishLookup()
			wait(released, "carrier release")
			if _, err := path.Lookup(testCtx, "later.test", IPv6); err != Stale {
				t.Fatalf("released path lookup = %v", err)
			}
		})
	}
}

func TestFailedUserBootstrapDoesNotTrySubscriptionOrSystemDNS(t *testing.T) {
	session := NewSession()
	defer session.Close()
	var queries atomic.Int32
	physical := Path{ID: "physical",
		Lookup: func(context.Context, string, Family) (Answers, error) {
			t.Error("failed user DNS fell back to System")
			return Answers{}, Destination
		},
		Dial: func(_ context.Context, _, address string) (net.Conn, error) {
			if address != "127.0.0.1:853" {
				t.Errorf("failed user DNS fell back to %s", address)
			}
			queries.Add(1)
			return nil, context.DeadlineExceeded
		}}
	policy := Policy{Kind: Server, Scope: "owner", DNS: &DNS{Transport: "dot", Address: "127.0.0.1:853", TLSName: "user.test"}}
	candidate := Candidate{Engine: "xray", Link: "fixture", BootstrapDNS: &DNS{Transport: "doh", Address: "[3000::1]:443", TLSName: "subscription.test"}}
	if _, err := policy.ResolveFirstHop(t.Context(), session, physical, candidate, "anchor.test"); err != Unavailable || queries.Load() != 2 {
		t.Fatalf("bootstrap timeout = %v, attempts = %d", err, queries.Load())
	}
}

func TestLiveProvenAnchorCarrierIsReused(t *testing.T) {
	session := NewSession()
	defer session.Close()
	dial := (&net.Dialer{}).DialContext
	var starts, closes atomic.Int32
	backend := Backend{
		Physical:      func(context.Context) (Path, error) { return Path{ID: "physical", Dial: dial}, nil },
		CandidateHost: func(c Candidate) (string, error) { return c.Link, nil },
		Server: func(context.Context, *Session, Policy, Candidate, Path, Endpoint) (Path, error) {
			starts.Add(1)
			return Path{ID: "anchor", Dial: dial, Release: func() { closes.Add(1) }}, nil
		},
	}
	policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: Server,
		Candidates: []Candidate{{Engine: "xray", Link: testIP1.String()}}}
	first, err := backend.Open(t.Context(), session, policy)
	if err != nil {
		t.Fatal(err)
	}
	second, err := backend.Open(t.Context(), session, policy)
	if err != nil {
		t.Fatal(err)
	}
	if starts.Load() != 1 {
		t.Fatalf("live proven anchor opened %d times, want 1", starts.Load())
	}
	release(first)
	if closes.Load() != 0 {
		t.Fatalf("live anchor closed while second caller held it")
	}
	release(second)
	if closes.Load() != 1 {
		t.Fatalf("live anchor closes = %d, want 1", closes.Load())
	}
}
