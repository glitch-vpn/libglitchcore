package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/miekg/dns"
)

// fakeOutside is a network of the test's own. An address with no entry in
// open stays silent.
type fakeOutside struct {
	records     map[uint16][]string // no entry: the resolver stays silent
	open        []string
	without     []uint16 // families with no physical default
	lookupTakes time.Duration

	lookups []uint16
	dialed  []string
}

func (f *fakeOutside) network() fetchPassNetwork {
	return fetchPassNetwork{
		lookup: func(ctx context.Context, _ string, record uint16) ([]net.IP, error) {
			f.lookups = append(f.lookups, record)
			answers, ok := f.records[record]
			if !ok {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			time.Sleep(f.lookupTakes)
			var addresses []net.IP
			for _, answer := range answers {
				addresses = append(addresses, net.ParseIP(answer))
			}
			return addresses, nil
		},
		connector: func(record uint16) (func(context.Context, netip.AddrPort) (net.Conn, error), error) {
			if slices.Contains(f.without, record) {
				return nil, errors.New("no default route")
			}
			return func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
				f.dialed = append(f.dialed, address.String())
				if slices.Contains(f.open, address.Addr().String()) {
					near, _ := net.Pipe()
					return near, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			}, nil
		},
	}
}

func TestFetchPassDial(t *testing.T) {
	a, aaaa := dns.TypeA, dns.TypeAAAA
	for name, test := range map[string]struct {
		host    string
		outside fakeOutside
		lookups []uint16
		dialed  []string
		failure owntraffic.Failure
		within  time.Duration
	}{
		"the address looked up is the one dialed": {
			outside: fakeOutside{records: map[uint16][]string{a: {"1.1.1.1"}}, open: []string{"1.1.1.1"}},
			lookups: []uint16{a}, dialed: []string{"1.1.1.1:443"},
		},
		"IPv6 after no A record": {
			outside: fakeOutside{records: map[uint16][]string{a: {}, aaaa: {"2606:4700::1"}}, open: []string{"2606:4700::1"}},
			lookups: []uint16{a, aaaa}, dialed: []string{"[2606:4700::1]:443"},
		},
		"IPv6 keeps its time after a silent resolver and silent addresses": {
			outside: fakeOutside{records: map[uint16][]string{a: {"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4"}, aaaa: {"2606:4700::1"}}, open: []string{"2606:4700::1"}},
			lookups: []uint16{a, aaaa}, dialed: []string{"1.1.1.1:443", "1.1.1.2:443", "[2606:4700::1]:443"},
			within: 2 * fetchPassAddressLimit,
		},
		"IPv6 after a silent A lookup": {
			outside: fakeOutside{records: map[uint16][]string{aaaa: {"2606:4700::1"}}, open: []string{"2606:4700::1"}},
			lookups: []uint16{a, aaaa}, dialed: []string{"[2606:4700::1]:443"}, within: fetchPassLookupLimit,
		},
		"a family without a default route is not asked for": {
			outside: fakeOutside{records: map[uint16][]string{a: {"1.1.1.1"}, aaaa: {"2606:4700::1"}}, open: []string{"2606:4700::1"}, without: []uint16{a}},
			lookups: []uint16{aaaa}, dialed: []string{"[2606:4700::1]:443"},
		},
		"no default route at all": {
			outside: fakeOutside{without: []uint16{a, aaaa}}, failure: owntraffic.Offline,
		},
		"everything silent": {
			outside: fakeOutside{records: map[uint16][]string{a: {"1.1.1.1", "1.1.1.2", "1.1.1.3"}, aaaa: {"2606:4700::1", "2606:4700::2"}}, lookupTakes: fetchPassLookupLimit / 2},
			lookups: []uint16{a, aaaa}, failure: owntraffic.Destination, within: fetchPassDialLimit,
			dialed: []string{"1.1.1.1:443", "1.1.1.2:443", "[2606:4700::1]:443", "[2606:4700::2]:443"},
		},
		"no address": {
			outside: fakeOutside{records: map[uint16][]string{a: {}, aaaa: {}}},
			lookups: []uint16{a, aaaa}, failure: owntraffic.Destination,
		},
		"a public address behind a private one": {
			outside: fakeOutside{records: map[uint16][]string{a: {"10.0.0.1", "1.1.1.1"}}, open: []string{"10.0.0.1", "1.1.1.1"}},
			lookups: []uint16{a}, dialed: []string{"1.1.1.1:443"},
		},
		"only private addresses": {
			outside: fakeOutside{records: map[uint16][]string{a: {"127.0.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1", "198.18.0.7"}, aaaa: {"::1", "fc00::7", "fe80::1", "64:ff9b::a00:1", "::ffff:1.1.1.1"}}},
			lookups: []uint16{a, aaaa}, failure: owntraffic.AddressRejected,
		},
		"a literal is not looked up": {
			host: "1.1.1.1", outside: fakeOutside{open: []string{"1.1.1.1"}}, dialed: []string{"1.1.1.1:443"},
		},
		"an IPv6 literal": {
			host: "2606:4700::1", outside: fakeOutside{open: []string{"2606:4700::1"}}, dialed: []string{"[2606:4700::1]:443"},
		},
		"a private literal":          {host: "192.168.1.1", failure: owntraffic.AddressRejected},
		"a mapped loopback literal":  {host: "::ffff:127.0.0.1", failure: owntraffic.AddressRejected},
		"a literal with a zone":      {host: "fe80::1%1", failure: owntraffic.AddressRejected},
		"a NAT64 loopback literal":   {host: "64:ff9b::7f00:1", failure: owntraffic.AddressRejected},
		"a literal of a lost family": {host: "2606:4700::1", outside: fakeOutside{without: []uint16{aaaa}}, failure: owntraffic.Offline},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := test.host
				if host == "" {
					host = "panel.test"
				}
				outside, began := test.outside, time.Now()
				conn, err := outside.network().dial(context.Background(), host, 443)
				if passed := time.Since(began); passed != test.within {
					t.Errorf("took %s, want %s", passed, test.within)
				}
				if test.failure == "" && err != nil || test.failure != "" && !errors.Is(err, test.failure) {
					t.Fatalf("dial = %v, want %q", err, test.failure)
				}
				if conn != nil {
					conn.Close()
				}
				if !slices.Equal(outside.lookups, test.lookups) || !slices.Equal(outside.dialed, test.dialed) {
					t.Errorf("looked up %v and dialed %v, want %v and %v", outside.lookups, outside.dialed, test.lookups, test.dialed)
				}
			})
		})
	}
}

// The machine's own resolvers are heard first, for both families.
func TestFetchPassAsksASecondResolverOnlyForAnAddressNobodyGave(t *testing.T) {
	a, aaaa := dns.TypeA, dns.TypeAAAA
	for name, test := range map[string]struct {
		records map[uint16][]string
		second  string // "" for a request that names no resolvers
		asked   int
		dialed  []string
		failure owntraffic.Failure
	}{
		"an address of the machine's": {map[uint16][]string{a: {"1.1.1.1"}}, "1.1.1.2", 0, []string{"1.1.1.1:443"}, ""},
		"an IPv6 one alone":           {map[uint16][]string{a: {}, aaaa: {"2606:4700::1"}}, "1.1.1.2", 0, []string{"[2606:4700::1]:443"}, ""},
		"a private one":               {map[uint16][]string{a: {"10.0.0.1"}, aaaa: {}}, "1.1.1.1", 0, nil, owntraffic.AddressRejected},
		"none":                        {map[uint16][]string{a: {}, aaaa: {}}, "1.1.1.1", 1, []string{"1.1.1.1:443"}, ""},
		"none, IPv6":                  {map[uint16][]string{a: {}, aaaa: {}}, "2606:4700::1", 1, []string{"[2606:4700::1]:443"}, ""},
		"0.0.0.0":                     {map[uint16][]string{a: {"0.0.0.0"}, aaaa: {}}, "1.1.1.1", 1, []string{"1.1.1.1:443"}, ""},
		"silence":                     {nil, "1.1.1.1", 1, []string{"1.1.1.1:443"}, ""},
		"a private second one":        {map[uint16][]string{a: {}, aaaa: {}}, "10.0.0.1", 1, nil, owntraffic.AddressRejected},
		"nobody else to ask":          {map[uint16][]string{a: {}, aaaa: {}}, "", 0, nil, owntraffic.Destination},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				outside := fakeOutside{records: test.records, open: []string{"1.1.1.1", "2606:4700::1", "10.0.0.1"}}
				network, asked, began := outside.network(), 0, time.Now()
				if test.second != "" {
					network.second = func(context.Context, string) (net.IP, error) {
						asked++
						time.Sleep(secondLookupLimit)
						return net.ParseIP(test.second), nil
					}
				}
				conn, err := network.dial(t.Context(), "panel.test", 443)
				if conn != nil {
					conn.Close()
				}
				if test.failure == "" && err != nil || test.failure != "" && !errors.Is(err, test.failure) {
					t.Errorf("dial = %v, want %q", err, test.failure)
				}
				if asked != test.asked || !slices.Equal(outside.dialed, test.dialed) || time.Since(began) > fetchPassDialLimit-fetchPassAddressLimit {
					t.Errorf("asked %d times, dialed %q after %v", asked, outside.dialed, time.Since(began))
				}
			})
		})
	}
}

func TestFetchPassDialStopsWithItsCaller(t *testing.T) {
	for name, outside := range map[string]fakeOutside{
		"in a lookup":  {},
		"in a connect": {records: map[uint16][]string{dns.TypeA: {"1.1.1.1"}, dns.TypeAAAA: {"2606:4700::1"}}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				time.AfterFunc(time.Second, cancel)
				began := time.Now()
				if _, err := outside.network().dial(ctx, "panel.test", 443); !errors.Is(err, owntraffic.Stale) {
					t.Fatalf("dial = %v", err)
				}
				if passed := time.Since(began); passed != time.Second {
					t.Fatalf("took %s", passed)
				}
			})
		})
	}
}

// The shares are written once: a lookup and every address of one family leave
// the other family a lookup and one whole address.
func TestFetchPassSharesFitItsDialLimit(t *testing.T) {
	if needs := 2*fetchPassLookupLimit + (fetchPassAddresses+1)*fetchPassAddressLimit; needs > fetchPassDialLimit {
		t.Fatalf("the shares take %s of %s", needs, fetchPassDialLimit)
	}
	if fetchPassAnswerLimit <= fetchPassDialLimit {
		t.Fatal("the client gives up before the service")
	}
}

// standingFetchPass registers a pass with no connections.
func standingFetchPass(t *testing.T) context.Context {
	t.Helper()
	ctx, end := context.WithCancel(context.Background())
	currentFetchPass.Store(&fetchPass{ctx: ctx, end: end})
	t.Cleanup(func() {
		end()
		currentFetchPass.Store(nil)
	})
	return ctx
}

func TestAStartEndsTheFetchPassAndThePings(t *testing.T) {
	x := &CoreController{}
	pass, pings := standingFetchPass(t), untilNextStart.Load()
	_, _, done, err := x.beginStart(engineStart{engine: "xray"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if pass.Err() == nil || pings.Err() == nil {
		t.Fatal("the pass or the pings outlived a start")
	}
}

func TestAStartOfTheRunningSessionEndsTheFetchPass(t *testing.T) {
	x := &CoreController{}
	s := &engineSession{x: x, engine: "xray"}
	x.current.Store(s)
	pass := standingFetchPass(t)
	x.replyAlreadyRunning(s, 0)
	if pass.Err() == nil {
		t.Fatal("the pass outlived a start")
	}
}

func TestAHoldEndsTheFetchPass(t *testing.T) {
	useFakeReplaceFilters(t)
	pass := standingFetchPass(t)
	askReplaceHold(t, 10)
	if pass.Err() == nil {
		t.Fatal("the pass outlived a hold")
	}
}

func TestFetchPassRequestIsRefusedWithoutItsHost(t *testing.T) {
	for _, request := range []string{``, `{}`, `{"host":"","port":443}`, `{"host":"panel.test"}`, `{"host":"panel.test","port":0}`,
		`{"host":"panel.test","port":70000}`, `{"host":"panel.test","port":"443"}`, `{"host":"` + strings.Repeat("panel.test", 26) + `","port":443}`} {
		_, err := readFetchPassTarget([]byte(request))
		if err == nil || strings.Contains(err.Error(), "panel.test") {
			t.Errorf("%.40s: %v", request, err)
		}
	}
	if target, err := readFetchPassTarget([]byte(`{"host":"panel.test","port":443}`)); err != nil || !reflect.DeepEqual(target, fetchPassTarget{Host: "panel.test", Port: 443}) {
		t.Fatalf("%+v, %v", target, err)
	}
	if target, err := readFetchPassTarget([]byte(`{"host":"panel.test","port":443,"servers":["9.9.9.9"` + strings.Repeat(`,"9.9.9.9"`, 2000) + `]}`)); err != nil || len(target.Servers) != 8 {
		t.Fatalf("%d servers, %v", len(target.Servers), err)
	}
}

func TestFetchPassIsNamedOnlyWhereItCanBeOpened(t *testing.T) {
	var caps struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal([]byte(coreCapabilities()), &caps); err != nil {
		t.Fatal(err)
	}
	if named := slices.Contains(caps.Features, "fetchPass"); named != (trafficBlockSupported && !buildModeService) {
		t.Fatalf("fetchPass named: %t", named)
	}
	_, err := OpenFetchPassJSON([]byte(`{"host":"panel.test","port":443}`))
	want := owntraffic.Unsupported
	if fetchPassSupported {
		want = owntraffic.Unavailable // TestMain leaves the service unasked.
	}
	if !errors.Is(err, want) {
		t.Fatalf("open = %v, want %v", err, want)
	}
}
