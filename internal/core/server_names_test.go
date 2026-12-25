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

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/miekg/dns"
)

// deviceSays takes the place of the device's own resolvers.
func deviceSays(t *testing.T, lookup func(ctx context.Context, host string, record uint16) ([]net.IP, error)) {
	t.Helper()
	real := lookupDevice
	lookupDevice = lookup
	t.Cleanup(func() { lookupDevice = real })
}

// says is how a resolver of a test answers: an address, or one of these.
const (
	silent  = "silent"
	denies  = "denies"
	fails   = "fails"
	noneOfA = "none" // the name is there, with no address of either family
)

const (
	cloudflare      = "https 1.1.1.1"
	google          = "https 8.8.8.8"
	plainCloudflare = "plain 1.1.1.1"
	plainGoogle     = "plain 8.8.8.8"
	device          = "device"
	truth           = "203.0.113.7"
	lie             = "188.0.2.66"
)

// aNetwork answers as says has it, by resolver, each after its delay, and notes
// who was asked for which record. A resolver it does not name must not be asked.
type aNetwork struct {
	mu     sync.Mutex
	says   map[string]string
	delay  map[string]time.Duration
	asked  []string
	lastAt time.Time
}

func (n *aNetwork) reply(ctx context.Context, t *testing.T, resolver string, record uint16) (string, error) {
	n.mu.Lock()
	n.asked = append(n.asked, resolver)
	n.lastAt = time.Now()
	says, delay := n.says[resolver], n.delay[resolver]
	n.mu.Unlock()
	if says == "" {
		t.Errorf("%s was asked for the name", resolver)
	}
	if says == silent {
		<-ctx.Done()
		return "", ctx.Err()
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(delay):
		return says, nil
	}
}

func (n *aNetwork) say(resolver, what string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.says[resolver] = what
}

func (n *aNetwork) take() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	asked := n.asked
	n.asked = nil
	return asked
}

func (n *aNetwork) use(t *testing.T) *aNetwork {
	t.Helper()
	deviceSays(t, func(ctx context.Context, _ string, record uint16) ([]net.IP, error) {
		says, err := n.reply(ctx, t, device, record)
		switch ip := net.ParseIP(says); {
		case err != nil:
			return nil, &net.DNSError{Err: err.Error(), IsTimeout: true}
		case ip != nil && (ip.To4() != nil) == (record == dns.TypeA):
			return []net.IP{ip}, nil
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	})
	replaceDNS(t, func(ctx context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error) {
		host, _, _ := net.SplitHostPort(server.address)
		way := "plain "
		if server.url != "" {
			way = "https "
		}
		says, err := n.reply(ctx, t, way+host, query.Question[0].Qtype)
		switch {
		case err != nil:
			return nil, err
		case says == denies:
			return answerWith(query, dns.RcodeNameError, ""), nil
		case says == fails:
			return answerWith(query, dns.RcodeServerFailure, ""), nil
		case says == "closed":
			return nil, errors.New("connection refused")
		}
		return answerWith(query, dns.RcodeSuccess, says), nil
	})
	return n
}

func addressOf(answer nameAnswer) string {
	if len(answer.ips) == 0 {
		return ""
	}
	return answer.ips[0].String()
}

func TestXrayServer_WhoIsAsked(t *testing.T) {
	chosen := dnsconfig.Config{Servers: []string{"9.9.9.9"}}
	const quad9 = "plain 9.9.9.9"
	for _, test := range []struct {
		name    string
		clear   bool
		session dnsconfig.Config
		says    map[string]string
		want    string
		asked   []string // each record is a question
		within  time.Duration
	}{
		{"the device knows it", false, dnsconfig.Config{}, map[string]string{device: truth}, truth, []string{device}, 0},
		{"a home server", false, dnsconfig.Config{}, map[string]string{device: "192.168.1.7"}, "192.168.1.7", []string{device}, 0},
		{"a carrier's shared address", false, dnsconfig.Config{}, map[string]string{device: "100.64.0.7"}, "100.64.0.7", []string{device}, 0},
		{"an IPv6-only server", false, dnsconfig.Config{}, map[string]string{device: "2001:db8::7"}, "2001:db8::7", []string{device, device}, 0},
		{"the network denies it", false, dnsconfig.Config{}, map[string]string{device: denies, cloudflare: truth}, truth, []string{device, device, cloudflare}, 0},
		{"the network blanks it", false, dnsconfig.Config{}, map[string]string{device: "0.0.0.0", cloudflare: truth}, truth, []string{device, device, cloudflare}, 0},
		{"IPv6 only, and denied", false, dnsconfig.Config{}, map[string]string{device: denies, cloudflare: "2001:db8::7"}, "2001:db8::7", []string{device, device, cloudflare, cloudflare}, 0},
		{"the device is silent", false, dnsconfig.Config{}, map[string]string{device: silent, cloudflare: truth}, truth, []string{device, cloudflare}, 3 * time.Second},
		{"Cloudflare is silent too", false, dnsconfig.Config{}, map[string]string{device: denies, cloudflare: silent, google: truth}, truth, []string{device, device, cloudflare, google}, 500 * time.Millisecond},
		{"Cloudflare is closed", false, dnsconfig.Config{}, map[string]string{device: denies, cloudflare: "closed", google: truth}, truth, []string{device, device, cloudflare, google}, 0},
		{"nobody answers", false, dnsconfig.Config{}, map[string]string{device: silent, cloudflare: silent, google: silent}, "", []string{device, cloudflare, google}, 5 * time.Second},
		{"a server on this computer", false, dnsconfig.Config{}, map[string]string{device: "127.0.0.1", cloudflare: denies}, "127.0.0.1", []string{device, device, cloudflare}, 0},
		{"a resolver is chosen", false, chosen, map[string]string{device: denies, quad9: truth}, truth, []string{device, device, quad9}, 0},
		{"the chosen one does not know it", false, chosen, map[string]string{device: denies, quad9: denies}, "", []string{device, device, quad9}, 0},
		{"the second chosen one does", false, dnsconfig.Config{Servers: []string{"9.9.9.9", "192.0.2.9"}}, map[string]string{device: denies, quad9: denies, "plain 192.0.2.9": truth}, truth, []string{device, device, quad9, "plain 192.0.2.9"}, 0},
		{"the chosen one cannot be asked", false, dnsconfig.Config{Servers: []string{"quic://192.0.2.1"}}, map[string]string{device: denies}, "", []string{device, device}, 0},
		{"in the clear, on this computer", true, dnsconfig.Config{}, map[string]string{device: "127.0.0.1"}, "127.0.0.1", []string{device}, 0},
		{"in the clear", true, dnsconfig.Config{}, map[string]string{device: denies}, "", []string{device, device}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				network := (&aNetwork{says: test.says}).use(t)
				var names serverNames
				names.note("Server.test", !test.clear)
				start := time.Now()
				answer, err := names.xrayServer(t.Context(), "server.test", test.session, &silentResolvers{})
				if addressOf(answer) != test.want || (err == nil) != (test.want != "") || time.Since(start) != test.within {
					t.Errorf("%v, %v after %v, want %q after %v", answer, err, time.Since(start), test.want, test.within)
				}
				if asked := network.take(); !slices.Equal(asked, test.asked) {
					t.Errorf("asked %q, want %q", asked, test.asked)
				}
				names.forget()
			})
		})
	}
}

// A name that also stands in a link in the clear is not looked for elsewhere.
func TestServerNames_OneLinkInTheClearSpeaksForItsName(t *testing.T) {
	var names serverNames
	names.note("server.test", true)
	names.note("SERVER.test.", false)
	names.note("server.test", true)
	proves, known := names.proves("server.test")
	if _, stranger := names.proves("unknown.test"); proves || !known || stranger {
		t.Fatal("a name of a server in the clear, or of none, is taken for a proven one")
	}
}

// The names of a pool are asked for one after another: who stayed silent for one
// of them is not waited for again.
func TestXrayServer_APoolWaitsOnceForASilentResolver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		network := (&aNetwork{says: map[string]string{device: silent, cloudflare: truth}}).use(t)
		var names serverNames
		quiet := new(silentResolvers)
		start := time.Now()
		for i := range 10 {
			host := fmt.Sprintf("server%d.test", i)
			names.note(host, true)
			if answer, err := names.xrayServer(t.Context(), host, dnsconfig.Config{}, quiet); err != nil || !answer.second {
				t.Errorf("%s: %v, %v", host, answer, err)
			}
		}
		if asked := network.take(); len(asked) != 12 || time.Since(start) != deviceLookupLimit+deviceSecondChance {
			t.Errorf("%d questions in %v", len(asked), time.Since(start))
		}
		network.say(cloudflare, silent)
		network.say(google, silent)
		quiet = new(silentResolvers)
		start = time.Now()
		for i := range 10 {
			host := fmt.Sprintf("late%d.test", i)
			names.note(host, true)
			_, _ = names.xrayServer(t.Context(), host, dnsconfig.Config{}, quiet)
		}
		if waited := time.Since(start); waited != deviceLookupLimit+secondLookupLimit+deviceSecondChance {
			t.Errorf("a pool waited %v for a network that is not there", waited)
		}
		names.forget()
	})
}

// serverLookups are the engines' ways to a server given by a name.
var serverLookups = map[string]func(*serverNames) (string, error){
	"xray": func(n *serverNames) (string, error) {
		answer, err := n.xrayServer(context.Background(), "server.test", dnsconfig.Config{}, &silentResolvers{})
		return addressOf(answer), err
	},
}

// A dead server's name is asked for over dials, retries and resets a few dozen
// times a night, whether the name is gone or only its server.
func TestServerNames_ANightOfADeadServer(t *testing.T) {
	for _, test := range []struct {
		name string
		says map[string]string
		most map[string]int
	}{
		{"the name is gone", map[string]string{device: denies, cloudflare: denies}, map[string]int{"xray": 42, "mihomo": 42}},
		// The device's answer is not to be trusted for longer than a minute.
		{"the server is", map[string]string{device: truth, cloudflare: truth}, map[string]int{"xray": 490, "mihomo": 42}},
	} {
		for engine, ask := range serverLookups {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					network := (&aNetwork{says: maps.Clone(test.says)}).use(t)
					var names serverNames
					names.note("server.test", true)
					names.linkReads(true)
					rounds, public := 0, 0
					for range 8 * 3600 * 2 { // two dials a second
						if _, err := ask(&names); (err == nil) != (test.says[device] == truth) {
							t.Fatal(err)
						}
						asked := network.take()
						if len(asked) != 0 {
							rounds++
						}
						for _, resolver := range asked {
							if resolver != device {
								public++
							}
						}
						time.Sleep(time.Second / 2)
					}
					if rounds > test.most[engine] || rounds < 30 {
						t.Errorf("asked for %d times in eight hours, want at most %d", rounds, test.most[engine])
					}
					if public > 42 {
						t.Errorf("the public resolvers were asked %d questions", public)
					}
					// Another network owes nothing to this one.
					names.forget()
					network.say(cloudflare, truth)
					if _, err := ask(&names); err != nil {
						t.Errorf("on another network: %v", err)
					}
					names.forget()
				})
			})
		}
	}
}

// A portal and a router with no line answer for names themselves. Nothing tells the
// core when that ends, so a session that is down hears of it within a minute.
func TestServerNames_AfterANetworkThatAnsweredForItself(t *testing.T) {
	const portalPage = "10.0.0.1"
	for what, says := range map[string]map[string]string{
		"a portal":                  {device: portalPage, cloudflare: "closed", google: "closed", plainCloudflare: portalPage, plainGoogle: portalPage},
		"a router with no line":     {device: denies, cloudflare: "closed", google: "closed", plainCloudflare: silent, plainGoogle: silent},
		"a portal that is not kind": {device: denies, cloudflare: "closed", google: "closed", plainCloudflare: denies, plainGoogle: denies},
	} {
		for engine, ask := range serverLookups {
			for _, lasted := range []time.Duration{time.Minute, 5 * time.Minute, 20 * time.Minute} {
				t.Run(fmt.Sprintf("%s/%s/%v", what, engine, lasted), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						network := (&aNetwork{says: maps.Clone(says)}).use(t)
						var names serverNames
						names.note("server.test", true)
						_, _ = ask(&names)
						names.linkReads(true)
						for start := time.Now(); time.Since(start) < lasted; time.Sleep(5 * time.Second) {
							_, _ = ask(&names)
						}
						for resolver := range says {
							network.say(resolver, truth)
						}
						start := time.Now()
						for {
							if at, _ := ask(&names); at == truth || time.Since(start) > time.Hour {
								break
							}
							time.Sleep(time.Second)
						}
						if waited := time.Since(start); waited > longestDoubtWait+time.Second {
							t.Errorf("the server was found %v after the network was well", waited)
						}
						names.forget()
					})
				})
			}
		}
	}
}

// One name that errs, or whose own servers are silent, says nothing of the
// device's resolver: the pool's home servers are still found by it.
func TestXrayServer_OneBadNameDoesNotMoveItsPool(t *testing.T) {
	for what, bad := range map[string]*net.DNSError{
		"it errs":         {Err: "server misbehaving", IsTemporary: true},
		"nobody knows it": {Err: "i/o timeout", IsTimeout: true},
	} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				(&aNetwork{says: map[string]string{device: "192.168.1.7", cloudflare: truth}}).use(t)
				well := lookupDevice
				deviceSays(t, func(ctx context.Context, host string, record uint16) ([]net.IP, error) {
					if host == "dead.test" {
						if bad.IsTimeout {
							<-ctx.Done()
						}
						return nil, bad
					}
					return well(ctx, host, record)
				})
				var names serverNames
				var quiet silentResolvers
				for _, host := range []string{"home1.test", "dead.test", "home2.test", "home3.test"} {
					names.note(host, true)
					answer, err := names.xrayServer(t.Context(), host, dnsconfig.Config{}, &quiet)
					if err != nil || host != "dead.test" && addressOf(answer) != "192.168.1.7" {
						t.Errorf("%s: %v, %v", host, answer, err)
					}
				}
				names.forget()
			})
		})
	}
}

// Go hands on Windows' 11004, a name with no such record, as an error of no kind.
func TestXrayServer_AnIPv6OnlyServerOnWindows(t *testing.T) {
	deviceSays(t, func(_ context.Context, _ string, record uint16) ([]net.IP, error) {
		if record == dns.TypeA {
			return nil, &net.DNSError{Err: "getaddrinfow: The requested name is valid, but no data of the requested type was found."}
		}
		return []net.IP{net.ParseIP("2001:db8::7")}, nil
	})
	var names serverNames
	defer names.forget()
	names.note("six.test", false)
	if answer, err := names.xrayServer(t.Context(), "six.test", dnsconfig.Config{}, &silentResolvers{}); err != nil || addressOf(answer) != "2001:db8::7" || answer.second {
		t.Fatalf("%v, %v", answer, err)
	}
}

// A chosen resolver given by a name that nobody finds is not looked for at every
// server of a pool, and one that is found is looked for once.
func TestXrayServer_APoolWithAChosenResolverGivenByName(t *testing.T) {
	session := dnsconfig.Config{Servers: []string{"https://dns.example/dns-query"}}
	for what, test := range map[string]struct {
		says   map[string]string
		within time.Duration
		asked  int
	}{
		"nobody answers": {map[string]string{device: silent, cloudflare: silent, google: silent}, 6 * time.Second, 0},
		"it is found":    {map[string]string{device: denies, cloudflare: "192.0.2.6", "https 192.0.2.6": truth}, 0, 1},
	} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				network := (&aNetwork{says: test.says}).use(t)
				var names serverNames
				var quiet silentResolvers
				start := time.Now()
				for i := range 50 {
					host := fmt.Sprintf("server%d.test", i)
					names.note(host, true)
					_, err := names.xrayServer(t.Context(), host, session, &quiet)
					if (err == nil) != (test.asked != 0) {
						t.Errorf("%s: %v", host, err)
					}
				}
				if waited := time.Since(start); waited > test.within {
					t.Errorf("the pool took %v", waited)
				}
				if test.asked != 0 {
					asked := network.take()
					if n := len(asked) - len(slices.DeleteFunc(slices.Clone(asked), func(who string) bool { return who == cloudflare })); n != test.asked {
						t.Errorf("the resolver was looked for %d times", n)
					}
				}
				names.forget()
			})
		})
	}
}

// An address serves on while its name brings nothing, but not for good: a machine
// can wake on another network untold. A server in the clear is not dialed at one.
func TestServerNames_AnOldAddressIsLetGo(t *testing.T) {
	for _, proves := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			network := (&aNetwork{says: map[string]string{device: "192.168.1.7", cloudflare: silent, google: silent}}).use(t)
			var names serverNames
			names.note("server.test", proves)
			ask := func() string {
				answer, _ := names.xrayServer(t.Context(), "server.test", dnsconfig.Config{}, &silentResolvers{})
				return addressOf(answer)
			}
			ask()
			network.say(device, denies)
			time.Sleep(2 * time.Minute)
			if got := ask(); (got != "") != proves {
				t.Errorf("proves itself %v: %q after two minutes", proves, got)
			}
			time.Sleep(oldAddressLife)
			if got := ask(); got != "" {
				t.Errorf("%q long after its network", got)
			}
			names.forget()
		})
	}
}

// A resolver of the interface that is silent beside one that answers does not use
// up the time of the question for IPv6 addresses.
func TestXrayServer_IPv6AfterASilentNeighbour(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		deviceSays(t, func(ctx context.Context, _ string, record uint16) ([]net.IP, error) {
			if record == dns.TypeA {
				<-ctx.Done()
				return nil, errNameRefused
			}
			select {
			case <-ctx.Done():
				return nil, errResolverSilent
			case <-time.After(300 * time.Millisecond):
				return []net.IP{net.ParseIP("2001:db8::7")}, nil
			}
		})
		var names serverNames
		names.note("six.test", false)
		if answer, err := names.xrayServer(t.Context(), "six.test", dnsconfig.Config{}, &silentResolvers{}); err != nil || addressOf(answer) != "2001:db8::7" {
			t.Errorf("%v, %v", answer, err)
		}
		names.forget()
	})
}

func TestServerNames_TheWaitsGrowTwofold(t *testing.T) {
	for _, test := range []struct {
		says error
		want []time.Duration // from the first question on
	}{
		{errNameDenied, []time.Duration{0, 1, 3, 7, 15, 31, 63, 127}},
		{errNameRefused, []time.Duration{0, 1, 3, 7, 15, 31, 63, 123}},
		{errResolverSilent, []time.Duration{0, 1, 3, 7, 15, 31, 63, 123}},
	} {
		synctest.Test(t, func(t *testing.T) {
			var names serverNames
			var asked []time.Duration
			start := time.Now()
			for time.Since(start) < 2*time.Minute+10*time.Second {
				_, _ = names.answer(t.Context(), "server.test", func(context.Context) (nameAnswer, error) {
					asked = append(asked, time.Since(start)/time.Second)
					return nameAnswer{}, test.says
				})
				time.Sleep(time.Second / 4)
			}
			if !slices.Equal(asked, test.want) {
				t.Errorf("%v: asked at %v s, want %v", test.says, asked, test.want)
			}
		})
	}
}

func TestServerNames_AnAddressOutlivesAFailureAndTheLinksReturn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		network := (&aNetwork{says: map[string]string{device: truth, cloudflare: denies}}).use(t)
		var names serverNames
		names.note("server.test", true)
		ask := func() string {
			answer, err := names.xrayServer(t.Context(), "server.test", dnsconfig.Config{}, &silentResolvers{})
			if err != nil {
				return err.Error()
			}
			return addressOf(answer)
		}
		ask()
		time.Sleep(serverNameLife - time.Second)
		ask()
		if asked := network.take(); len(asked) != 1 {
			t.Errorf("asked %d times in a minute", len(asked))
		}
		network.say(device, denies)
		time.Sleep(time.Second)
		if got := ask(); got != truth {
			t.Errorf("after a lookup that failed: %q, want the address that worked", got)
		}
		// Down, the name is asked for again; up, the waits start over.
		network.say(device, truth)
		names.linkReads(true)
		for range 600 {
			ask()
			time.Sleep(time.Second)
		}
		names.linkReads(false)
		network.take()
		names.linkReads(true)
		network.say(device, "203.0.113.8")
		if got := ask(); got != "203.0.113.8" {
			t.Errorf("a new outage still waits as the last one did: %q", got)
		}
		names.forget()
	})
}

func TestServerNames_DialsShareALookupThatOutlivesTheFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		network := (&aNetwork{says: map[string]string{device: truth}, delay: map[string]time.Duration{device: time.Second}}).use(t)
		var names serverNames
		ask := func(ctx context.Context) error {
			_, err := names.xrayServer(ctx, "server.test", dnsconfig.Config{}, &silentResolvers{})
			return err
		}
		impatient, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		go func() {
			if err := ask(impatient); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("a dial that ended waits on: %v", err)
			}
		}()
		synctest.Wait()
		start := time.Now()
		var dials sync.WaitGroup
		for range 5 {
			dials.Go(func() {
				if err := ask(t.Context()); err != nil {
					t.Error(err)
				}
			})
		}
		dials.Wait()
		if asked := network.take(); len(asked) != 1 || time.Since(start) != time.Second {
			t.Errorf("asked %d times in %v", len(asked), time.Since(start))
		}
		// The end of the session ends a lookup at once.
		network.say(device, silent)
		time.Sleep(serverNameLife)
		done := make(chan error, 1)
		go func() {
			_, err := names.xrayServer(t.Context(), "other.test", dnsconfig.Config{}, &silentResolvers{})
			done <- err
		}()
		synctest.Wait()
		start = time.Now()
		names.forget()
		if err := <-done; err == nil || time.Since(start) != 0 {
			t.Errorf("the lookup ended %v after the session with %v", time.Since(start), err)
		}
	})
}

// The network beneath, not the liveness schedule, makes a session forget.
func TestSessionForgetsItsNamesWithTheNetwork(t *testing.T) {
	for what, happen := range map[string]func(x *CoreController, s *engineSession){
		"a reported change of network": func(x *CoreController, _ *engineSession) { x.requestServerConnectionReset() },
		"the session's end":            func(_ *CoreController, s *engineSession) { s.end() },
	} {
		x := &CoreController{}
		s := &engineSession{x: x, run: newTestSession().run}
		x.current.Store(s)
		look := func(context.Context) (nameAnswer, error) { return nameAnswer{}, errNameRefused }
		_, _ = s.names.answer(t.Context(), "server.test", look)
		happen(x, s)
		if what != "the session's end" {
			if _, err := s.names.answer(t.Context(), "server.test", look); !errors.Is(err, errNameRefused) {
				t.Errorf("%s: no more lookups: %v", what, err)
			}
			continue
		}
		if _, err := s.names.answer(t.Context(), "server.test", look); !errors.Is(err, errSessionEnded) {
			t.Errorf("%s: a lookup after it: %v", what, err)
		}
		if len(s.names.entries) != 0 {
			t.Errorf("%s: names kept", what)
		}
	}
}

func TestLiveness_TellsTheNamesThatTheLinkIsDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSession()
		up := false
		s.startLiveness(livenessParams{
			engine:  "test",
			timings: livenessTimingsQuickAt(time.Second),
			probe: func(context.Context) (time.Duration, error) {
				if up {
					return time.Millisecond, nil
				}
				return 0, errors.New("no answer")
			},
		})
		time.Sleep(time.Minute)
		if !s.names.linkIsDown() {
			t.Error("the link is down and the names do not know")
		}
		up = true
		time.Sleep(10 * time.Minute)
		if s.names.linkIsDown() {
			t.Error("the link is up and the names do not know")
		}
		s.stopLiveness()
	})
}
