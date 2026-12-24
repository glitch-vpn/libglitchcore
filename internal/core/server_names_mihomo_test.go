package core

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func init() {
	serverLookups["mihomo"] = func(n *serverNames) error {
		_, err := n.mihomoServer(context.Background(), "server.test", dns.TypeA)
		return err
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
