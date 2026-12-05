package owntraffic

import (
	"context"
	"net"
	"net/netip"
	"slices"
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
		Server: func(_ context.Context, _ *Session, _ Scope, c Candidate, previous Path, endpoint Endpoint) (Path, error) {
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

func TestEstablishedServerGenerationRefusesNewPhysicalNameLookup(t *testing.T) {
	session := NewSession()
	defer session.Close()
	now := time.Unix(100, 0)
	session.now = func() time.Time { return now }
	backend := Backend{
		CandidateHost: func(Candidate) (string, error) { return "anchor.test", nil },
		Physical: func(context.Context) (Path, error) {
			return Path{ID: "physical", Dial: (&net.Dialer{}).DialContext, Lookup: func(_ context.Context, _ string, family Family) (Answers, error) {
				if now.After(time.Unix(100, 0)) {
					t.Error("an established generation issued new bootstrap DNS")
				}
				if family == IPv4 {
					return Answers{}, Destination
				}
				return Answers{Addresses: []netip.Addr{testIP1}, TTLKnown: true, TTL: time.Second}, nil
			}}, nil
		},
		Server: func(_ context.Context, _ *Session, _ Scope, _ Candidate, previous Path, _ Endpoint) (Path, error) {
			return Path{ID: "exit", Dial: previous.Dial}, nil
		},
	}
	policy := Policy{Version: Version, Revision: 1, Scope: "owner", Kind: Server, SystemDNS: true,
		Candidates: []Candidate{{Engine: "xray", Link: "fixture"}}}
	path, err := backend.Open(t.Context(), session, policy)
	if err != nil {
		t.Fatal(err)
	}
	release(path)
	now = now.Add(2 * time.Second)
	if _, err := backend.Open(t.Context(), session, policy); err != BootstrapRefused {
		t.Fatalf("expired bootstrap result = %v", err)
	}
}
