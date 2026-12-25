//go:build !no_xray

package core

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	xrayNet "github.com/xtls/xray-core/common/net"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/liveness"
)

const turnsVLESS = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@server.test:443?security=tls&sni=server.test"

// aTurnedSession is an xray session whose probe reaches a server only at the
// addresses that are alive, by the way its sockets are dialed.
type aTurnedSession struct {
	*engineSession
	turns   *addressTurns
	network *aNetwork

	mu     sync.Mutex
	alive  map[string]bool
	hangs  bool // what is not alive is silent instead of refusing
	rx     uint64
	dialed []string
	upAt   time.Time
}

func startTurned(t *testing.T, links []string, session dnsconfig.Config, says map[string]string, alive ...string) *aTurnedSession {
	t.Helper()
	s := &aTurnedSession{engineSession: newTestSession(), alive: map[string]bool{}, network: (&aNetwork{says: maps.Clone(says)}).use(t)}
	s.links, s.opts.dns = links, session
	for _, address := range alive {
		s.alive[address] = true
	}
	built, err := s.buildXray()
	if err != nil {
		t.Fatal(err)
	}
	s.turns = newAddressTurns(&s.names, built, session)
	routes := map[string]func() (string, error){}
	for i, tag := range built.OutboundTags {
		// As the config has it: the address the start found, else the name.
		at := xrayNet.ParseAddress(built.Servers[i])
		if given, ok := s.names.given(built.Servers[i]); ok && links[i][:3] != "ss:" {
			at = xrayNet.IPAddress(given.ips[0])
		}
		route := s.turns.route(tag, func(ctx context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
			if server.Address.Family().IsDomain() {
				answer, err := s.names.xrayServer(ctx, server.Address.Domain(), session, &silentResolvers{})
				if err != nil {
					return server, "", err
				}
				server.Address = xrayNet.IPAddress(answer.ips[0])
			}
			return server, "", nil
		})
		routes[tag] = func() (string, error) {
			dialed, _, err := route(t.Context(), xrayNet.TCPDestination(at, 443))
			return dialed.Address.String(), err
		}
	}
	s.startLiveness(livenessParams{
		engine:  "xray",
		timings: defaultLivenessTimings(),
		reset:   func() {},
		turns:   s.turns,
		traffic: func() (uint64, uint64, bool) {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.rx, 0, true
		},
		probe: func(ctx context.Context) (time.Duration, error) {
			for _, tag := range built.OutboundTags {
				address, err := routes[tag]()
				if err != nil {
					continue
				}
				s.mu.Lock()
				s.dialed = append(s.dialed, address)
				alive := s.alive[address]
				if alive && s.upAt.IsZero() {
					s.upAt = time.Now()
				}
				s.mu.Unlock()
				if alive {
					return time.Millisecond, nil
				}
			}
			if s.hangs {
				<-ctx.Done()
				return 0, ctx.Err()
			}
			return 0, errors.New("connection refused")
		},
	})
	return s
}

func (s *aTurnedSession) set(address string, alive bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alive[address] = alive
}

func (s *aTurnedSession) takeDialed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	dialed := s.dialed
	s.dialed = nil
	slices.Sort(dialed)
	return slices.Compact(dialed)
}

func (s *aTurnedSession) up() bool { return liveness.State(s.linkState.Load()) == liveness.StateUp }

func TestAddressTurns_AFalseAddressAtTheStart(t *testing.T) {
	for name, link := range map[string]string{
		"VLESS": turnsVLESS, "Trojan": "trojan://pw@server.test:443", "Shadowsocks": "ss://chacha20-ietf-poly1305:pw@server.test:8388",
		"REALITY": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@server.test:443?security=reality&pbk=MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI&fp=chrome",
	} {
		for _, hangs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/silent %v", name, hangs), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					start := time.Now()
					s := startTurned(t, []string{link}, dnsconfig.Config{}, map[string]string{device: lie, cloudflare: truth}, truth)
					s.mu.Lock()
					s.hangs = hangs
					s.mu.Unlock()
					time.Sleep(15 * time.Second)
					if !s.up() {
						t.Error("not connected in 15 s")
					} else {
						t.Logf("connected after %v", s.upAt.Sub(start))
					}
					if asked := s.network.take(); len(asked) == 0 || asked[len(asked)-1] != cloudflare || slices.Index(asked, cloudflare) != len(asked)-1 {
						t.Errorf("asked %q, want Cloudflare once and last", asked)
					}
					s.end()
				})
			})
		}
	}
}

// A session that has worked keeps its address, whatever happens to its server.
func TestAddressTurns_ASessionThatWasUpNeverMoves(t *testing.T) {
	for name, up := range map[string]func(*aTurnedSession){
		"a probe answered": func(*aTurnedSession) { time.Sleep(5 * time.Second) },
		"data alone for a minute": func(s *aTurnedSession) {
			for range 400 {
				s.mu.Lock()
				s.rx += 1000
				s.mu.Unlock()
				time.Sleep(time.Second / 4)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const first = "203.0.113.50"
				alive := []string{first}
				if name != "a probe answered" {
					alive = nil
				}
				s := startTurned(t, []string{turnsVLESS}, dnsconfig.Config{}, map[string]string{device: first, cloudflare: truth}, alive...)
				up(s)
				if !s.up() {
					t.Fatal("never up")
				}
				s.set(first, false)
				s.set(truth, true)
				s.network.take()
				s.takeDialed()
				time.Sleep(10 * time.Minute)
				s.turns.networkChanged()
				time.Sleep(time.Minute)
				if asked, dialed := s.network.take(), s.takeDialed(); len(asked) != 0 || !slices.Equal(dialed, []string{first}) {
					t.Errorf("asked %q and dialed %q", asked, dialed)
				}
				s.set(first, true)
				time.Sleep(time.Minute)
				if !s.up() {
					t.Error("not back a minute after its server")
				}
				s.end()
			})
		})
	}
}

func TestAddressTurns_AServerThatWasAwayAtTheStart(t *testing.T) {
	for _, away := range []time.Duration{5 * time.Second, 30 * time.Second, 90 * time.Second} {
		t.Run(away.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const first = "203.0.113.50"
				s := startTurned(t, []string{turnsVLESS}, dnsconfig.Config{}, map[string]string{device: first, cloudflare: truth})
				time.Sleep(away)
				s.set(first, true)
				time.Sleep(105 * time.Second)
				if !s.up() {
					t.Error("not back within a turn")
				}
				s.takeDialed()
				time.Sleep(10 * time.Minute)
				if dialed := s.takeDialed(); !slices.Equal(dialed, []string{first}) {
					t.Errorf("then dialed %q", dialed)
				}
				s.end()
			})
		})
	}
}

// Bytes that arrive as the turn passes speak for the address before.
func TestAddressTurns_LateBytesDoNotSettleTheWrongAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const first = "203.0.113.50"
		s := startTurned(t, []string{turnsVLESS}, dnsconfig.Config{}, map[string]string{device: first, cloudflare: truth})
		for deadline := time.Now().Add(time.Minute); !slices.Contains(s.takeDialed(), truth) && time.Now().Before(deadline); {
			time.Sleep(100 * time.Millisecond)
		}
		s.mu.Lock()
		s.rx += 1000
		s.alive[first] = true
		s.mu.Unlock()
		time.Sleep(2 * time.Minute)
		if !s.up() {
			t.Error("stayed at the wrong address")
		}
		s.end()
	})
}

func TestAddressTurns_WhoTakesNone(t *testing.T) {
	const public = "203.0.113.50"
	secondIsLocal := map[string]string{device: public, cloudflare: "192.168.1.9"}
	for _, test := range []struct {
		name, link string
		session    dnsconfig.Config
		says       map[string]string
		asked      []string // past the device
	}{
		{"a home address", turnsVLESS, dnsconfig.Config{}, map[string]string{device: "192.168.1.7"}, nil},
		{"a carrier's shared address", turnsVLESS, dnsconfig.Config{}, map[string]string{device: "100.64.0.7"}, nil},
		{"a local IPv6 address", turnsVLESS, dnsconfig.Config{}, map[string]string{device: "fd00::7"}, nil},
		{"a server given by its address", "trojan://pw@203.0.113.50:443", dnsconfig.Config{}, nil, nil},
		{"SOCKS", "socks5://user:pw@server.test:1080", dnsconfig.Config{}, map[string]string{device: public}, nil},
		{"HTTP", "http://user:pw@server.test:8080", dnsconfig.Config{}, map[string]string{device: public}, nil},
		{"HTTPS", "https://user:pw@server.test:8443", dnsconfig.Config{}, map[string]string{device: public}, nil},
		{"the same address", turnsVLESS, dnsconfig.Config{}, map[string]string{device: public, cloudflare: public}, []string{cloudflare}},
		{"a local second one", turnsVLESS, dnsconfig.Config{}, secondIsLocal, []string{cloudflare}},
		{"no second one", turnsVLESS, dnsconfig.Config{}, map[string]string{device: public, cloudflare: denies}, []string{cloudflare, cloudflare}},
		{"the first came from the second resolver", turnsVLESS, dnsconfig.Config{}, map[string]string{device: denies, cloudflare: public}, []string{cloudflare}},
		{"a chosen resolver", turnsVLESS, dnsconfig.Config{Servers: []string{"9.9.9.9"}}, map[string]string{device: public, "plain 9.9.9.9": public}, []string{"plain 9.9.9.9"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := startTurned(t, []string{test.link}, test.session, test.says)
				s.takeDialed()
				time.Sleep(8 * time.Hour)
				asked := slices.DeleteFunc(s.network.take(), func(resolver string) bool { return resolver == device })
				if dialed := s.takeDialed(); len(dialed) != 1 || !slices.Equal(asked, test.asked) {
					t.Errorf("dialed %q, asked %q, want %q", dialed, asked, test.asked)
				}
				s.end()
			})
		})
	}
}

func TestAddressTurns_HTTPSClosedIsTriedLessAndLess(t *testing.T) {
	for name, session := range map[string]dnsconfig.Config{"none chosen": {}, "a silent chosen one": {Servers: []string{"https://9.9.9.9/dns-query"}}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// What is not named here must not be asked.
				says := map[string]string{device: lie, cloudflare: silent, google: silent}
				counted := cloudflare
				if len(session.Servers) != 0 {
					counted = "https 9.9.9.9"
					says = map[string]string{device: lie, counted: silent}
				}
				s := startTurned(t, []string{turnsVLESS}, session, says)
				time.Sleep(8 * time.Hour)
				tries := 0
				for _, resolver := range s.network.take() {
					if resolver == counted {
						tries++
					}
				}
				if tries > 42 || tries < 10 {
					t.Errorf("tried %d times in eight hours", tries)
				}
				// A change of network asks at once, at the reset that follows.
				s.network.say(counted, truth)
				s.set(truth, true)
				s.turns.networkChanged()
				time.Sleep(6 * time.Minute)
				if !s.up() {
					t.Error("not up on a network that lets the question through")
				}
				s.end()
			})
		})
	}
}

// Two servers of one provider behind a stub's address each reach their own.
func TestAddressTurns_TwoNamesAtOneAddress(t *testing.T) {
	deviceSays(t, func(context.Context, string, uint16) ([]net.IP, error) { return []net.IP{net.ParseIP(lie)}, nil })
	var names serverNames
	names.note("one.test", true)
	turns := &addressTurns{names: &names, servers: map[string]*turnServer{
		"proxy-0": {host: "one.test", first: net.ParseIP(lie), second: net.ParseIP("203.0.113.1")},
		"proxy-1": {host: "two.test", first: net.ParseIP(lie), second: net.ParseIP("203.0.113.2")},
	}, onSecond: true}
	direct := func(_ context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
		return server, "", nil
	}
	for _, dial := range []struct{ tag, to, want string }{
		{"proxy-0", lie, "203.0.113.1"},
		{"proxy-1", lie, "203.0.113.2"},
		{"proxy-1", "two.test", "203.0.113.2"},
		{"proxy-1", "download.test", "download.test"},
		{"proxy-1", "198.51.100.9", "198.51.100.9"},
		{"route-0", lie, lie},
	} {
		dialed, _, _ := turns.route(dial.tag, direct)(t.Context(), xrayNet.TCPDestination(xrayNet.ParseAddress(dial.to), 443))
		if dialed.Address.String() != dial.want {
			t.Errorf("%s to %s dialed %s, want %s", dial.tag, dial.to, dialed.Address, dial.want)
		}
	}
}

func TestAddressTurns_APoolsTurnOutlastsAMeasurement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		links := make([]string, 20)
		for i := range links {
			links[i] = fmt.Sprintf("trojan://pw@server%d.test:443", i)
		}
		s := startTurned(t, links, dnsconfig.Config{}, map[string]string{device: lie, cloudflare: truth})
		var turned []time.Duration
		start, second := time.Now(), false
		for time.Since(start) < 10*time.Minute {
			s.turns.mu.Lock()
			now := s.turns.onSecond
			s.turns.mu.Unlock()
			if now != second {
				second = now
				turned = append(turned, time.Since(start))
			}
			time.Sleep(time.Second)
		}
		if len(turned) < 3 {
			t.Fatalf("turned at %v", turned)
		}
		for i := range turned[1:] {
			if lasted := turned[i+1] - turned[i]; lasted < poolTurn-time.Second {
				t.Errorf("a turn lasted %v", lasted)
			}
		}
		questions := 0
		for _, resolver := range s.network.take() {
			if resolver == cloudflare {
				questions++
			}
		}
		if questions != len(links) {
			t.Errorf("%d questions for %d names", questions, len(links))
		}
		s.end()
	})
}

func TestAddressTurns_StopDuringTheQuestion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startTurned(t, []string{turnsVLESS}, dnsconfig.Config{}, map[string]string{device: lie, cloudflare: silent, google: silent})
		for !slices.Contains(s.network.take(), cloudflare) {
			time.Sleep(100 * time.Millisecond)
		}
		start := time.Now()
		s.end()
		if waited := time.Since(start); waited != 0 {
			t.Errorf("the stop waited %v", waited)
		}
	})
}
