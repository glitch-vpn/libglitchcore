//go:build !no_mihomo

package core

import (
	"context"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func init() {
	serverLookups["mihomo"] = func(n *serverNames) (string, error) {
		answer, err := n.mihomoServer(context.Background(), "server.test", dns.TypeA)
		return addressOf(answer), err
	}
}

func TestMihomoServer_WhoIsAsked(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	for _, test := range []struct {
		name   string
		clear  bool
		down   bool
		record uint16
		says   map[string]string
		delay  map[string]time.Duration
		want   string
		asked  []string
		within time.Duration
	}{
		{"the true answer over HTTPS", false, false, dns.TypeA, map[string]string{cloudflare: truth}, nil, truth, []string{cloudflare}, 0},
		{"it comes late", false, false, dns.TypeA, map[string]string{cloudflare: truth, google: truth}, map[string]time.Duration{cloudflare: ms(600), google: ms(600)}, truth, []string{cloudflare, google}, ms(600)},
		{"a home name", false, false, dns.TypeA, map[string]string{cloudflare: denies, device: "192.168.1.7"}, nil, "192.168.1.7", []string{cloudflare, device}, 0},
		{"HTTPS is closed", false, false, dns.TypeA, map[string]string{cloudflare: "closed", google: "closed", plainCloudflare: truth, plainGoogle: truth}, map[string]time.Duration{plainCloudflare: ms(30), plainGoogle: ms(30)}, truth, []string{cloudflare, google, plainCloudflare, plainGoogle}, ms(30)},
		{"HTTPS is silent and the device lies", false, false, dns.TypeA, map[string]string{cloudflare: silent, google: silent, plainCloudflare: truth, plainGoogle: truth, device: lie}, map[string]time.Duration{plainCloudflare: ms(30), plainGoogle: ms(30)}, truth, []string{cloudflare, google, plainCloudflare, plainGoogle}, ms(780)},
		{"the device alone answers", false, false, dns.TypeA, map[string]string{cloudflare: silent, google: silent, plainCloudflare: silent, plainGoogle: silent, device: truth}, nil, truth, []string{cloudflare, google, plainCloudflare, plainGoogle, device}, time.Second},
		{"the link is down and HTTPS is slow", false, true, dns.TypeA, map[string]string{cloudflare: truth, google: truth, device: lie}, map[string]time.Duration{cloudflare: ms(1500), google: ms(1500)}, truth, []string{cloudflare, google}, ms(1500)},
		{"the name is nowhere", false, false, dns.TypeA, map[string]string{cloudflare: denies, device: denies}, nil, "", []string{cloudflare, device}, 0},
		{"no IPv6", false, false, dns.TypeAAAA, map[string]string{cloudflare: noneOfA}, nil, "", []string{cloudflare}, 0},
		{"IPv6", false, false, dns.TypeAAAA, map[string]string{cloudflare: "2001:db8::7"}, nil, "2001:db8::7", []string{cloudflare}, 0},
		{"IPv6 that only the device knows", false, false, dns.TypeAAAA, map[string]string{cloudflare: denies, device: "fd00::7"}, nil, "fd00::7", []string{cloudflare, device}, 0},
		{"in the clear, a server on this computer", true, false, dns.TypeA, map[string]string{plainCloudflare: "127.0.0.1", plainGoogle: "127.0.0.1"}, map[string]time.Duration{plainCloudflare: ms(30), plainGoogle: ms(30)}, "127.0.0.1", []string{plainCloudflare, plainGoogle}, ms(30)},
		{"in the clear, a router answers with the home address", true, false, dns.TypeA, map[string]string{plainCloudflare: "192.168.1.7", plainGoogle: "192.168.1.7"}, map[string]time.Duration{plainCloudflare: ms(30), plainGoogle: ms(30)}, "192.168.1.7", []string{plainCloudflare, plainGoogle}, ms(30)},
		{"in the clear, the device alone answers", true, true, dns.TypeA, map[string]string{plainCloudflare: silent, plainGoogle: silent, device: truth}, nil, truth, []string{plainCloudflare, plainGoogle, device}, time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				network := (&aNetwork{says: test.says, delay: test.delay}).use(t)
				var names serverNames
				names.note("server.test", !test.clear)
				names.linkReads(test.down)
				start := time.Now()
				answer, err := names.mihomoServer(t.Context(), "server.test", test.record)
				if addressOf(answer) != test.want || (err == nil) != (test.want != "") || time.Since(start) != test.within {
					t.Errorf("%v, %v after %v, want %q after %v", answer, err, time.Since(start), test.want, test.within)
				}
				asked := network.take()
				slices.Sort(asked)
				want := slices.Sorted(slices.Values(test.asked))
				if asked = slices.Compact(asked); !slices.Equal(asked, want) {
					t.Errorf("asked %q, want %q", asked, want)
				}
				names.forget()
			})
		})
	}
}

// A ping of a server that is not the session's is asked for at each press.
func TestMihomoServer_APingIsNotHeldBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		network := (&aNetwork{says: map[string]string{plainCloudflare: denies, plainGoogle: denies, device: denies}}).use(t)
		var names serverNames
		for range 3 {
			if _, err := names.mihomoServer(t.Context(), "ping.test", dns.TypeA); err == nil || !slices.Contains(network.take(), device) {
				t.Errorf("not asked for: %v", err)
			}
		}
	})
}

// An encrypted resolver that took the connection is only slow: a lie told in plain
// does not get in before it. One that takes none is not waited for.
func TestMihomoServer_ASlowLinkAndANetworkThatLies(t *testing.T) {
	for _, test := range []struct {
		slow    time.Duration
		reached bool
		want    string
		within  time.Duration
	}{
		{700 * time.Millisecond, true, truth, 700 * time.Millisecond},
		{800 * time.Millisecond, true, truth, 800 * time.Millisecond},
		{2500 * time.Millisecond, true, truth, 2500 * time.Millisecond},
		{time.Minute, true, lie, 2750 * time.Millisecond},
		{time.Minute, false, lie, 750 * time.Millisecond},
	} {
		synctest.Test(t, func(t *testing.T) {
			real := encryptedReached
			encryptedReached = func() bool { return test.reached }
			defer func() { encryptedReached = real }()
			(&aNetwork{
				says:  map[string]string{cloudflare: truth, google: truth, plainCloudflare: lie, plainGoogle: lie, device: lie},
				delay: map[string]time.Duration{cloudflare: test.slow, google: test.slow},
			}).use(t)
			var names serverNames
			names.note("server.test", true)
			start := time.Now()
			answer, err := names.mihomoServer(t.Context(), "server.test", dns.TypeA)
			if err != nil || addressOf(answer) != test.want || time.Since(start) != test.within {
				t.Errorf("%v, reached %v: %v, %v after %v", test.slow, test.reached, answer, err, time.Since(start))
			}
			names.forget()
		})
	}
}

// The questions about mihomo's servers leave by the dialer its servers are reached
// with, which in proxy mode is not bound to the physical interface; xray's servers
// are always reached by that one.
func TestServerNames_TheQuestionGoesTheWayOfTheServer(t *testing.T) {
	for engine, ask := range serverLookups {
		for _, proves := range []bool{true, false} {
			var names serverNames
			names.note("server.test", proves)
			deviceSays(t, func(context.Context, string, uint16) ([]net.IP, error) { return nil, errNameRefused })
			replaceDNS(t, func(ctx context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error) {
				if _, own := ctx.Value(nameServerDialKey{}).(nameServerDial); own != (engine == "mihomo") {
					t.Errorf("%s asks %s by a way of its own: %v", engine, server.address, own)
				}
				return answerWith(query, dns.RcodeNameError, ""), nil
			})
			_, _ = ask(&names)
			names.forget()
		}
	}
}

func TestDialLikeMihomo_CarriesDNS(t *testing.T) {
	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	streams, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	answer := dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		_ = w.WriteMsg(answerWith(query, dns.RcodeSuccess, truth))
	})
	for _, server := range []*dns.Server{{PacketConn: packets, Handler: answer}, {Listener: streams, Handler: answer}} {
		go func() { _ = server.ActivateAndServe() }()
	}
	defer packets.Close()
	defer streams.Close()
	ctx := askingThrough(t.Context(), dialLikeMihomo)
	for _, server := range []nameServer{{network: "udp4", address: packets.LocalAddr().String()}, {network: "tcp4", address: streams.Addr().String()}} {
		if got, err := askNameServer(ctx, server, "server.test", dns.TypeA); err != nil || addressOf(got) != truth {
			t.Errorf("%s: %v, %v", server.network, got, err)
		}
	}
}
