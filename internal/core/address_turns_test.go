//go:build !no_xray

package core

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

const (
	device     = "device"
	cloudflare = "https://1.1.1.1/dns-query"
	google     = "https://8.8.8.8/dns-query"

	silent = "silent"
	denies = "denies"
	empty  = "empty"

	truth    = "203.0.113.7"
	lie      = "188.0.2.66"
	vlessTLS = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@server.test:443?security=tls&sni=server.test"
	ssByName = "ss://chacha20-ietf-poly1305:pw@server.test:8388"
)

// aNetwork is what each resolver says for every name: an address, or one of the
// words above. A resolver it does not list denies the name.
type aNetwork struct {
	mu    sync.Mutex
	says  map[string]string
	asked []string
}

func useNetwork(t *testing.T, says map[string]string) *aNetwork {
	t.Helper()
	n := &aNetwork{says: maps.Clone(says)}
	ipv4, server, outside, route := lookupIPv4, lookupServer, askOutside, xrayServerRoute
	t.Cleanup(func() { lookupIPv4, lookupServer, askOutside, xrayServerRoute = ipv4, server, outside, route })
	xrayServerRoute = nil
	lookupServer = func(ctx context.Context, _ string, record uint16) ([]net.IP, error) {
		ip, err := n.answer(ctx, device, record)
		if errors.Is(err, context.DeadlineExceeded) {
			err = errResolverSilent
		}
		if err == nil && ip == nil {
			err = &net.DNSError{Err: "no such host", IsNotFound: true}
		}
		return []net.IP{ip}, err
	}
	lookupIPv4 = func(ctx context.Context, host string) ([]net.IP, error) { return lookupServer(ctx, host, dns.TypeA) }
	askOutside = func(ctx context.Context, resolver string, query *dns.Msg) (*dns.Msg, error) {
		ip, err := n.answer(ctx, resolver, query.Question[0].Qtype)
		if err != nil {
			return nil, err
		}
		answer := new(dns.Msg).SetReply(query)
		header := dns.RR_Header{Name: query.Question[0].Name, Rrtype: query.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
		switch {
		case n.said(resolver) == denies:
			answer.Rcode = dns.RcodeNameError
		case ip != nil && header.Rrtype == dns.TypeA:
			answer.Answer = []dns.RR{&dns.A{Hdr: header, A: ip}}
		case ip != nil:
			answer.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: ip}}
		}
		return answer, nil
	}
	return n
}

func (n *aNetwork) said(resolver string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if said, listed := n.says[resolver]; listed {
		return said
	}
	return denies
}

func (n *aNetwork) say(resolver, what string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.says[resolver] = what
}

func (n *aNetwork) answer(ctx context.Context, resolver string, record uint16) (net.IP, error) {
	n.mu.Lock()
	n.asked = append(n.asked, resolver)
	n.mu.Unlock()
	said := n.said(resolver)
	if said == silent {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ip := net.ParseIP(said)
	if (ip.To4() != nil) != (record == dns.TypeA) {
		ip = nil
	}
	return ip, nil
}

// past are the resolvers asked besides the device's since the last call, in turn.
func (n *aNetwork) past() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	asked := slices.DeleteFunc(n.asked, func(resolver string) bool { return resolver == device })
	n.asked = nil
	return asked
}

// aTurnedSession is an xray session whose probe reaches a server only at the
// addresses that are alive, by the way its sockets are dialed. A dial by name
// that the route leaves so reaches what the device says.
type aTurnedSession struct {
	*engineSession
	*aNetwork
	turns *addressTurns

	state  sync.Mutex
	alive  map[string]bool
	hangs  bool // what is not alive is silent instead of refusing
	rx     uint64
	dialed []string
	upAt   time.Time
	resets int
}

func startTurned(t *testing.T, links []string, chosen []string, says map[string]string, hangs bool, alive ...string) *aTurnedSession {
	t.Helper()
	s := &aTurnedSession{engineSession: newTestSession(), aNetwork: useNetwork(t, says), alive: map[string]bool{}, hangs: hangs}
	s.links = links
	for _, address := range alive {
		s.alive[address] = true
	}
	built, err := s.buildXray()
	if err != nil {
		t.Fatal(err)
	}
	s.turns = newAddressTurns(built, s.found, dnsconfig.Config{Servers: chosen})
	dials := make([]func(context.Context) string, len(built.OutboundTags))
	for i, tag := range built.OutboundTags {
		// As the config has it: the IPv4 address of the start, but for the
		// protocols that keep the name.
		at := xrayNet.ParseAddress(built.Servers[i])
		keepsName := slices.ContainsFunc([]string{"ss:", "socks5:", "http:", "https:"}, func(scheme string) bool { return strings.HasPrefix(links[i], scheme) })
		if ip := net.ParseIP(s.said(device)); ip.To4() != nil && !keepsName && at.Family().IsDomain() {
			at = xrayNet.IPAddress(ip)
		}
		route := s.turns.route(tag)
		dials[i] = func(ctx context.Context) string {
			dialed := xrayNet.TCPDestination(at, 443)
			if route != nil {
				dialed, _, _ = route(ctx, dialed)
			}
			if dialed.Address.Family().IsDomain() {
				return s.said(device)
			}
			return dialed.Address.IP().String()
		}
	}
	s.startLiveness(livenessParams{
		engine: "xray", timings: defaultLivenessTimings(), turns: s.turns,
		reset: func() {
			s.state.Lock()
			defer s.state.Unlock()
			s.resets++
		},
		traffic: func() (uint64, uint64, bool) {
			s.state.Lock()
			defer s.state.Unlock()
			return s.rx, 0, true
		},
		probe: func(ctx context.Context) (time.Duration, error) {
			for _, dial := range dials {
				address := dial(ctx)
				s.state.Lock()
				s.dialed = append(s.dialed, address)
				alive := s.alive[address]
				if alive && s.upAt.IsZero() {
					s.upAt = time.Now()
				}
				s.state.Unlock()
				if alive {
					return time.Millisecond, nil
				}
			}
			if hangs {
				<-ctx.Done()
				return 0, ctx.Err()
			}
			return 0, errors.New("connection refused")
		},
	})
	return s
}

func (s *aTurnedSession) set(address string, alive bool) {
	s.state.Lock()
	defer s.state.Unlock()
	s.alive[address] = alive
}

func (s *aTurnedSession) receive(bytes uint64) {
	s.state.Lock()
	defer s.state.Unlock()
	s.rx += bytes
}

// takeDialed is where the session dialed since the last call, each once.
func (s *aTurnedSession) takeDialed() []string {
	s.state.Lock()
	defer s.state.Unlock()
	dialed := s.dialed
	s.dialed = nil
	slices.Sort(dialed)
	return slices.Compact(dialed)
}

func (s *aTurnedSession) untilDialed(t *testing.T, address string) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); !slices.Contains(s.takeDialed(), address); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s was not dialed", address)
		}
	}
}

func (s *aTurnedSession) up() bool { return liveness.State(s.linkState.Load()) == liveness.StateUp }

func (s *aTurnedSession) untilUp(limit time.Duration) time.Duration {
	start := time.Now()
	for !s.up() && time.Since(start) < limit {
		time.Sleep(100 * time.Millisecond)
	}
	return time.Since(start)
}

// Who is asked for the name, and how long the connect takes, on a network that
// gives the server's address, none, or a false one.
func TestAddressTurns_ConnectsAt(t *testing.T) {
	const six = "2001:db8::7"
	for _, test := range []struct {
		name, link string
		says       map[string]string
		hangs      bool
		at         string
		within     time.Duration
		past       []string
	}{
		{"an honest network", vlessTLS, map[string]string{device: truth, cloudflare: lie}, false, truth, 0, nil},
		{"an honest network, by name", ssByName, map[string]string{device: truth, cloudflare: lie}, false, truth, 0, nil},
		{"a home server", vlessTLS, map[string]string{device: "192.168.1.7"}, false, "192.168.1.7", 0, nil},
		{"an IPv6-only server", vlessTLS, map[string]string{device: six}, false, six, 0, nil},
		{"a denied name", vlessTLS, map[string]string{device: denies, cloudflare: truth}, false, truth, 0, []string{cloudflare}},
		{"a denied name, by name", ssByName, map[string]string{device: denies, cloudflare: truth}, false, truth, 0, []string{cloudflare}},
		{"a denied IPv6-only name", vlessTLS, map[string]string{device: denies, cloudflare: six}, false, six, 0, []string{cloudflare, cloudflare}},
		{"0.0.0.0", ssByName, map[string]string{device: "0.0.0.0", cloudflare: truth}, false, truth, 0, []string{cloudflare}},
		{"127.0.0.1", vlessTLS, map[string]string{device: "127.0.0.1", cloudflare: truth}, false, truth, 5 * time.Second, []string{cloudflare}},
		{"a silent DNS server", vlessTLS, map[string]string{device: silent, cloudflare: truth}, true, truth, 7 * time.Second, []string{cloudflare}},
		{"Cloudflare silent", vlessTLS, map[string]string{device: denies, cloudflare: silent, google: truth}, false, truth, 2 * time.Second, []string{cloudflare, google}},
		{"Cloudflare has no address", vlessTLS, map[string]string{device: denies, cloudflare: empty, google: truth}, false, truth, 0, []string{cloudflare, cloudflare, google}},
		{"a false address that refuses", vlessTLS, map[string]string{device: lie, cloudflare: truth}, false, truth, 5 * time.Second, []string{cloudflare}},
		{"a false address that is silent", vlessTLS, map[string]string{device: lie, cloudflare: truth}, true, truth, 12 * time.Second, []string{cloudflare}},
		{"a false address, Trojan", "trojan://pw@server.test:443", map[string]string{device: lie, cloudflare: truth}, true, truth, 12 * time.Second, []string{cloudflare}},
		{"a false address, Hysteria2", "hysteria2://pw@server.test:443", map[string]string{device: lie, cloudflare: truth}, true, truth, 12 * time.Second, []string{cloudflare}},
		{"a false address, by name", ssByName, map[string]string{device: lie, cloudflare: truth}, true, truth, 12 * time.Second, []string{cloudflare}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				s := startTurned(t, []string{test.link}, nil, test.says, test.hangs, test.at)
				defer s.end()
				time.Sleep(20 * time.Second)
				s.state.Lock()
				took := s.upAt.Sub(start)
				s.state.Unlock()
				if !s.up() || took > test.within {
					t.Errorf("up %v after %v, want %v", s.up(), took, test.within)
				}
				if past := s.past(); !slices.Equal(past, test.past) {
					t.Errorf("asked %q, want %q", past, test.past)
				}
			})
		})
	}
}

// Nobody new hears these names, and the dials go where they went.
func TestAddressTurns_WhoNeverMoves(t *testing.T) {
	const public = "203.0.113.50"
	const inTheClear = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@server.test:443"
	for _, test := range []struct {
		name, link string
		says       map[string]string
		past       []string
	}{
		{"a home address", vlessTLS, map[string]string{device: "192.168.1.7", cloudflare: truth}, nil},
		{"a carrier's shared address", vlessTLS, map[string]string{device: "100.64.0.7", cloudflare: truth}, nil},
		{"a local IPv6 address", vlessTLS, map[string]string{device: "fd00::7", cloudflare: truth}, nil},
		{"a server given by its address", "trojan://pw@203.0.113.50:443", nil, nil},
		{"SOCKS", "socks5://user:pw@server.test:1080", map[string]string{device: public, cloudflare: truth}, nil},
		{"SOCKS denied", "socks5://user:pw@server.test:1080", map[string]string{device: denies, cloudflare: truth}, nil},
		{"HTTP", "http://user:pw@server.test:8080", map[string]string{device: public, cloudflare: truth}, nil},
		{"HTTPS", "https://user:pw@server.test:8443", map[string]string{device: public, cloudflare: truth}, nil},
		{"VLESS in the clear at home", inTheClear, map[string]string{device: "192.168.1.7", cloudflare: truth}, nil},
		{"VLESS in the clear on the machine", inTheClear, map[string]string{device: "127.0.0.1", cloudflare: truth}, nil},
		{"the same address", vlessTLS, map[string]string{device: public, cloudflare: public}, []string{cloudflare}},
		{"a local second one", vlessTLS, map[string]string{device: public, cloudflare: "192.168.1.9"}, []string{cloudflare}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := startTurned(t, []string{test.link}, nil, test.says, false)
				defer s.end()
				time.Sleep(8 * time.Hour)
				s.turns.mu.Lock()
				defer s.turns.mu.Unlock()
				if dialed, past := s.takeDialed(), s.past(); len(dialed) != 1 || !s.turns.turned.IsZero() || !slices.Equal(past, test.past) {
					t.Errorf("dialed %q, asked %q, want one address and %q", dialed, past, test.past)
				}
			})
		})
	}
}

func TestAddressTurns_AChosenResolverIsAskedAloneAfterTheDevice(t *testing.T) {
	const first, second = "https://9.9.9.9/dns-query", "9.9.9.9"
	for _, test := range []struct {
		name string
		says map[string]string
		up   bool
	}{
		{"the first knows", map[string]string{device: denies, first: truth, cloudflare: truth}, true},
		{"the second knows", map[string]string{device: denies, first: silent, second: truth, cloudflare: truth}, true},
		{"the first denies", map[string]string{device: denies, first: denies, second: truth, cloudflare: truth}, true},
		{"a false answer", map[string]string{device: lie, first: truth, cloudflare: truth}, true},
		{"both silent", map[string]string{device: denies, first: silent, second: silent, cloudflare: truth}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := startTurned(t, []string{vlessTLS}, []string{first, second}, test.says, false, truth)
				defer s.end()
				time.Sleep(10 * time.Minute)
				past := s.past()
				if s.up() != test.up || len(past) == 0 || slices.Contains(past, cloudflare) || slices.Contains(past, google) {
					t.Errorf("up %v, want %v, asked %q", s.up(), test.up, past)
				}
			})
		})
	}
}

// A session that has worked keeps its address, whatever happens to its server.
func TestAddressTurns_ASessionThatWasUpNeverMoves(t *testing.T) {
	const first = "203.0.113.50"
	for name, probed := range map[string]bool{"a probe answered": true, "a few bytes came": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := startTurned(t, []string{vlessTLS}, nil, map[string]string{device: first, cloudflare: truth}, false, truth)
				defer s.end()
				s.set(first, probed)
				if !probed {
					time.Sleep(500 * time.Millisecond)
					s.receive(1000)
				}
				time.Sleep(3 * time.Second)
				if !s.up() {
					t.Fatal("never up")
				}
				s.set(first, false)
				time.Sleep(10 * time.Minute)
				select {
				case s.livenessReset <- struct{}{}: // the network changed
				default:
				}
				time.Sleep(time.Minute)
				if past, dialed := s.past(), s.takeDialed(); s.up() || len(past) != 0 || !slices.Equal(dialed, []string{first}) {
					t.Errorf("up %v, asked %q, dialed %q", s.up(), past, dialed)
				}
				s.set(first, true)
				if waited := s.untilUp(2 * time.Minute); waited > time.Minute {
					t.Errorf("back %v after its server", waited)
				}
			})
		})
	}
}

// An address found in a turn is kept from the first answer of a probe.
func TestAddressTurns_ATurnThatCarriedAProbeIsTheLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startTurned(t, []string{vlessTLS}, nil, map[string]string{device: lie, cloudflare: truth}, false, truth)
		defer s.end()
		s.untilUp(time.Minute)
		time.Sleep(5 * time.Second)
		s.set(truth, false)
		s.takeDialed()
		time.Sleep(10 * time.Minute)
		if dialed := s.takeDialed(); s.up() || !slices.Equal(dialed, []string{truth}) {
			t.Errorf("up %v, dialed %q", s.up(), dialed)
		}
	})
}

// Where the ping address does not answer through the exit, a page does.
func TestAddressTurns_ATurnThatCarriedAPageIsTheLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startTurned(t, []string{vlessTLS}, nil, map[string]string{device: lie, cloudflare: truth}, false)
		defer s.end()
		s.untilDialed(t, truth)
		for range 10 {
			s.receive(1000)
			time.Sleep(time.Second)
		}
		s.takeDialed()
		time.Sleep(10 * time.Minute)
		if dialed := s.takeDialed(); s.up() || !slices.Equal(dialed, []string{truth}) {
			t.Errorf("up %v, dialed %q", s.up(), dialed)
		}
	})
}

// A change of network resets the connections too, and says nothing of the address.
func TestAddressTurns_AChangeOfNetworkMakesNoTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startTurned(t, []string{vlessTLS}, nil, map[string]string{device: lie, cloudflare: truth}, false)
		defer s.end()
		s.untilDialed(t, truth)
		for range 5 {
			s.livenessReset <- struct{}{}
			time.Sleep(time.Second)
		}
		if dialed := s.takeDialed(); !slices.Equal(dialed, []string{truth}) {
			t.Errorf("dialed %q", dialed)
		}
	})
}

// A phone connects at boot, before it has a network, and the network lies.
func TestAddressTurns_AFalseAddressAfterAStartWithNoNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startTurned(t, []string{vlessTLS}, nil, map[string]string{device: silent, cloudflare: silent, google: silent}, false, truth)
		defer s.end()
		time.Sleep(30 * time.Second)
		s.say(device, lie)
		s.say(cloudflare, truth)
		if waited := s.untilUp(10 * time.Minute); waited > 2*time.Minute {
			t.Errorf("up %v after the network came", waited)
		}
	})
}

// The ping address does not answer through this exit, and the second address does
// not serve: pages go on loading, since the first ones settled the address.
func TestAddressTurns_PagesLoadWithoutAProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const first = "203.0.113.50"
		s := startTurned(t, []string{vlessTLS}, nil, map[string]string{device: first, cloudflare: truth}, false)
		defer s.end()
		for page := range 20 {
			for range 25 {
				time.Sleep(200 * time.Millisecond)
				s.receive(1000)
			}
			s.turns.mu.Lock()
			moved := s.turns.onSecond
			s.turns.mu.Unlock()
			if moved {
				t.Fatalf("page %d would not load", page)
			}
			time.Sleep(40 * time.Second)
		}
		if past := s.past(); len(past) != 0 {
			t.Errorf("asked %q", past)
		}
	})
}

// The same, with nobody opening a page until the session has begun its turns.
func TestAddressTurns_PagesLoadWithoutAProbeAfterAnIdleStart(t *testing.T) {
	for _, idle := range []time.Duration{3 * time.Second, 30 * time.Second, 10 * time.Minute} {
		t.Run(idle.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := startTurned(t, []string{vlessTLS}, nil, map[string]string{device: "203.0.113.50", cloudflare: truth}, false)
				defer s.end()
				time.Sleep(idle)
				failed := 0
				for range 40 {
					loaded := false
					for range 25 {
						time.Sleep(200 * time.Millisecond)
						s.turns.mu.Lock()
						moved := s.turns.onSecond
						s.turns.mu.Unlock()
						if !moved {
							s.receive(1000)
							loaded = true
						}
					}
					if !loaded {
						failed++
					}
					time.Sleep(40 * time.Second)
				}
				if failed > 4 {
					t.Errorf("%d pages of 40 did not load", failed)
				}
			})
		})
	}
}

func TestAddressTurns_AServerThatWasAwayAtTheStart(t *testing.T) {
	const first = "203.0.113.50"
	for name, c := range map[string]struct {
		links []string
		limit time.Duration
	}{
		"one server": {[]string{vlessTLS}, 75 * time.Second},
		"a pool":     {[]string{vlessTLS, "trojan://pw@two.test:443"}, 2 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			for away := 5 * time.Second; away < 5*time.Minute; away += 7 * time.Second {
				synctest.Test(t, func(t *testing.T) {
					s := startTurned(t, c.links, nil, map[string]string{device: first, cloudflare: truth}, false)
					defer s.end()
					time.Sleep(away)
					s.set(first, true)
					if waited := s.untilUp(10 * time.Minute); waited > c.limit {
						t.Errorf("away for %v, back after %v", away, waited)
					}
					s.takeDialed()
					time.Sleep(10 * time.Minute)
					if dialed := s.takeDialed(); !slices.Equal(dialed, []string{first}) {
						t.Errorf("then dialed %q", dialed)
					}
				})
			}
		})
	}
}

// Bytes that arrive as the turn passes speak for the address before.
func TestAddressTurns_LateBytesDoNotSettleTheWrongAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const first = "203.0.113.50"
		s := startTurned(t, []string{vlessTLS}, nil, map[string]string{device: first, cloudflare: truth}, false)
		defer s.end()
		s.untilDialed(t, truth)
		s.receive(1000)
		s.set(first, true)
		if waited := s.untilUp(time.Second); waited > time.Second {
			t.Fatal("the bytes were not seen")
		}
		time.Sleep(2 * time.Minute)
		if dialed := s.takeDialed(); !s.up() || !slices.Contains(dialed, first) {
			t.Errorf("up %v, dialed %q: stayed at the wrong address", s.up(), dialed)
		}
	})
}

// A sign-in page answers for every name with an address of its own and lets no
// question out. After the sign-in the session finds its server by itself.
func TestAddressTurns_AfterASignIn(t *testing.T) {
	const page = "198.51.100.1"
	for _, link := range []string{vlessTLS, ssByName} {
		for _, lasted := range []time.Duration{time.Minute, 10 * time.Minute, 47 * time.Minute} {
			t.Run(link[:3]+" "+lasted.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s := startTurned(t, []string{link}, nil, map[string]string{device: page, cloudflare: silent, google: silent}, false)
					defer s.end()
					time.Sleep(lasted)
					for _, resolver := range []string{device, cloudflare, google} {
						s.say(resolver, truth)
					}
					s.set(truth, true)
					if waited := s.untilUp(time.Hour); waited > 95*time.Second {
						t.Errorf("up %v after the sign-in", waited)
					}
				})
			})
		}
	}
}

// With nobody chosen, Google does not hear a name that Cloudflare denies.
func TestAddressTurns_ADenialByCloudflareIsEnough(t *testing.T) {
	n := useNetwork(t, map[string]string{google: truth})
	if ip, err := askSecondResolver(t.Context(), "server.test", dnsconfig.Config{}); !errors.Is(err, errNameDenied) || !slices.Equal(n.past(), []string{cloudflare}) {
		t.Errorf("%v, %v", ip, err)
	}
}

// A plain denial can be the network's own, so it is not believed for long.
func TestAddressTurns_AfterAPlainDenial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const chosen = "9.9.9.9"
		s := startTurned(t, []string{vlessTLS}, []string{chosen}, map[string]string{device: denies, chosen: denies}, false, truth)
		defer s.end()
		time.Sleep(47 * time.Minute)
		s.say(chosen, truth)
		if waited := s.untilUp(time.Hour); waited > 2*time.Minute {
			t.Errorf("up %v after the name came", waited)
		}
	})
}

// An address the tunnel gave an app leads back into the tunnel.
func TestAddressTurns_AFakeAddressIsNoAnswer(t *testing.T) {
	books := fakeAddressBooks
	defer func() { fakeAddressBooks = books }()
	fakeAddressBooks = []func(netip.Addr) (string, bool){func(addr netip.Addr) (string, bool) { return "server.test", addr.String() == lie }}
	synctest.Test(t, func(t *testing.T) {
		s := startTurned(t, []string{ssByName}, nil, map[string]string{device: lie, cloudflare: lie, google: truth}, false, truth)
		defer s.end()
		time.Sleep(3 * time.Second)
		if past := s.past(); !s.up() || !slices.Equal(slices.Compact(past), []string{cloudflare, google}) {
			t.Errorf("up %v, asked %q", s.up(), past)
		}
	})
}

func TestAddressTurns_ANightOfADeadServer(t *testing.T) {
	for _, test := range []struct {
		name  string
		says  map[string]string
		least int
		most  int
	}{
		{"a dead server", map[string]string{device: truth, cloudflare: truth}, 1, 1},
		{"a dead server with two addresses", map[string]string{device: lie, cloudflare: truth}, 1, 1},
		{"a dead name", nil, 10, 60},
		{"a dead server the device does not know", map[string]string{device: denies, cloudflare: truth}, 1, 8 * 60},
		{"HTTPS closed", map[string]string{device: lie, cloudflare: silent, google: silent}, 10, 8 * 60},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := startTurned(t, []string{vlessTLS}, nil, test.says, false)
				defer s.end()
				time.Sleep(8 * time.Hour)
				asked := 0
				for _, resolver := range s.past() {
					if resolver == cloudflare {
						asked++
					}
				}
				if t.Logf("Cloudflare asked %d times", asked); asked < test.least || asked > test.most {
					t.Errorf("asked %d times, want %d to %d", asked, test.least, test.most)
				}
			})
		})
	}
}

func TestAddressTurns_APool(t *testing.T) {
	links := make([]string, 20)
	for i := range links {
		links[i] = fmt.Sprintf("trojan://pw@server%d.test:443", i)
	}
	synctest.Test(t, func(t *testing.T) {
		s := startTurned(t, links, nil, map[string]string{device: lie, cloudflare: truth}, false)
		defer s.end()
		var turned []time.Duration
		for start, second := time.Now(), false; time.Since(start) < 10*time.Minute; time.Sleep(time.Second) {
			s.turns.mu.Lock()
			now := s.turns.onSecond
			s.turns.mu.Unlock()
			if now != second {
				second, turned = now, append(turned, time.Since(start))
			}
		}
		if len(turned) < 3 || turned[0] > 15*time.Second {
			t.Fatalf("turned at %v", turned)
		}
		for i := range turned[1:] {
			if lasted := turned[i+1] - turned[i]; lasted < poolTurn-time.Second {
				t.Errorf("a turn lasted %v", lasted)
			}
		}
		if past := s.past(); len(past) != len(links) {
			t.Errorf("%d questions for %d names", len(past), len(links))
		}
	})
}

// A route's server is no member of the pool: its dials are left as they were, and
// so are those of a download from another server.
func TestAddressTurns_EachOutboundReachesItsOwnServer(t *testing.T) {
	n := useNetwork(t, map[string]string{device: lie, cloudflare: truth})
	lookup := func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP(lie)}, nil }
	built, err := xrayconfig.BuildConfigPreResolvedBy([]string{"trojan://pw@one.test:443", "trojan://pw@two.test:443"},
		xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, xrayconfig.InstanceLogLevel, lookup)
	if err != nil {
		t.Fatal(err)
	}
	turns := newAddressTurns(built, map[string]net.IP{"one.test": net.ParseIP(lie), "two.test": net.ParseIP(lie)}, dnsconfig.Config{})
	turns.servers["proxy-0"].second, turns.servers["proxy-1"].second = net.ParseIP("203.0.113.1"), net.ParseIP("203.0.113.2")
	turns.onSecond = true
	for _, dial := range []struct{ tag, to, want string }{
		{"proxy-0", lie, "203.0.113.1"},
		{"proxy-1", lie, "203.0.113.2"},
		{"proxy-1", "TWO.test", "203.0.113.2"},
		{"proxy-1", "download.test", "download.test"},
		{"proxy-1", "198.51.100.9", "198.51.100.9"},
	} {
		dialed, _, err := turns.route(dial.tag)(t.Context(), xrayNet.TCPDestination(xrayNet.ParseAddress(dial.to), 443))
		if err != nil || dialed.Address.String() != dial.want {
			t.Errorf("%s to %s dialed %s, %v, want %s", dial.tag, dial.to, dialed.Address, err, dial.want)
		}
	}
	if turns.route("route-0") != nil || len(n.asked) != 0 {
		t.Errorf("a route's server has a way of its own, asked %q", n.asked)
	}
}

// The dial of a name the device knows tries each of its addresses, so the name
// is left to it.
func TestAddressTurns_ANameTheDeviceKnowsIsLeftToTheDial(t *testing.T) {
	s := &engineSession{links: []string{ssByName}}
	useNetwork(t, map[string]string{device: truth})
	built, err := s.buildXray()
	if err != nil {
		t.Fatal(err)
	}
	named := xrayNet.TCPDestination(xrayNet.DomainAddress("server.test"), 8388)
	if dialed, _, err := newAddressTurns(built, s.found, dnsconfig.Config{}).route(built.OutboundTags[0])(t.Context(), named); err != nil || dialed != named {
		t.Errorf("dialed %s, %v", dialed, err)
	}
}

func TestAddressTurns_AStopEndsTheQuestion(t *testing.T) {
	for name, says := range map[string]map[string]string{
		"before a turn": {device: lie, cloudflare: silent, google: silent},
		"in a dial":     {device: denies, cloudflare: silent, google: silent},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := startTurned(t, []string{vlessTLS}, nil, says, false)
				for len(s.past()) == 0 {
					time.Sleep(100 * time.Millisecond)
				}
				start := time.Now()
				s.end()
				if waited := time.Since(start); waited != 0 {
					t.Errorf("the stop waited %v", waited)
				}
				if past := s.past(); len(past) != 0 || name == "before a turn" && s.resets != 0 {
					t.Errorf("then asked %q, reset %d times", past, s.resets)
				}
			})
		})
	}
}

// The engine itself, started on a network that denies the server's name, dials
// the address the session's own resolver gives. The tunnel's resolver is nobody's
// choice.
func TestXrayStart_DialsANameTheNetworkDenies(t *testing.T) {
	stored := "xray://" + base64.RawURLEncoding.EncodeToString([]byte(`[{"protocol":"trojan","settings":{"servers":[{"address":"server.test","port":443,"password":"pw"}]},"streamSettings":{"network":"tcp","security":"tls"}}]`))
	for _, test := range []struct {
		link   string
		chosen []string
		asked  string
	}{
		{vlessTLS, nil, cloudflare}, {vlessTLS, []string{"9.9.9.9"}, "9.9.9.9"}, {ssByName, nil, cloudflare}, {stored, nil, cloudflare},
	} {
		n := useNetwork(t, map[string]string{device: denies, test.asked: truth})
		dialed := make(chan string, 64)
		xrayServerRoute = xraydialer.SocketRoute(func(_ context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
			select {
			case dialed <- server.Address.String():
			default:
			}
			return server, "", errors.New("far enough")
		})
		s := newTestSession()
		s.links, s.opts.dns.Servers, s.opts.dnsServer = []string{test.link}, test.chosen, "8.8.4.4"
		built, err := s.buildXray()
		if err != nil {
			t.Fatal(err)
		}
		run, err := s.startXray(built, false)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		go func() {
			if conn, err := run.dial(xrayconfig.ExitEchoTag)(ctx, "tcp", "flow.test:80"); err == nil {
				_, _ = conn.Write([]byte("hello"))
				<-ctx.Done()
				_ = conn.Close()
			}
		}()
		select {
		case address := <-dialed:
			if past := n.past(); address != truth || !slices.Equal(past, []string{test.asked}) {
				t.Errorf("%.5s: dialed %s, asked %q", test.link, address, past)
			}
		case <-ctx.Done():
			t.Errorf("%.5s: no dial", test.link)
		}
		cancel()
		run.closeAndWait()
	}
}

func TestAddressTurns_ADialThatEndedWaitsForNobodysLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useNetwork(t, map[string]string{device: silent, cloudflare: silent, google: silent})
		turns := &addressTurns{servers: map[string]*turnServer{"proxy": {host: "server.test", finding: make(chan struct{}, 1)}}}
		named := xrayNet.TCPDestination(xrayNet.DomainAddress("server.test"), 443)
		var first sync.WaitGroup
		defer first.Wait()
		first.Go(func() { _, _, _ = turns.route("proxy")(t.Context(), named) })
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		if _, _, _ = turns.route("proxy")(ctx, named); time.Since(start) != time.Second {
			t.Errorf("waited %v", time.Since(start))
		}
	})
}
