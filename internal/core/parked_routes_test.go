package core

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"testing"

	"go4.org/netipx"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestParkedRoutesCoverTheWindowsTunnel(t *testing.T) {
	sink := parkedRoutes(true, false, nil)
	direct := make([]netip.Prefix, 0, len(routing.LocalNetworkTunBypass))
	for _, cidr := range routing.LocalNetworkTunBypass {
		direct = append(direct, netip.MustParsePrefix(cidr))
	}
	servers := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("10.0.0.4")}

	addresses := append([]netip.Addr(nil), servers...)
	for _, list := range [][]netip.Prefix{sink, parkedLAN} {
		for _, prefix := range list {
			first := prefix.Addr()
			addresses = append(addresses, first.Prev(), first, first.Next())
		}
	}
	rng := rand.New(rand.NewSource(179))
	for i := 0; i < 5000; i++ {
		var v4 [4]byte
		var v6 [16]byte
		_, _ = rng.Read(v4[:])
		_, _ = rng.Read(v6[:])
		addresses = append(addresses, netip.AddrFrom4(v4), netip.AddrFrom16(v6))
	}

	if len(sink) > 64 || len(parkedRoutes(false, false, nil)) > 64 {
		t.Fatal("the base lists exceed 64 routes")
	}
	var sinkSetBuilder netipx.IPSetBuilder
	for _, p := range sink {
		sinkSetBuilder.AddPrefix(p)
	}
	sinkSet, _ := sinkSetBuilder.IPSet()
	for _, lanDirect := range []bool{false, true} {
		routes := parkedRoutes(false, lanDirect, servers)
		var actual, want netipx.IPSetBuilder
		for _, p := range routes {
			actual.AddPrefix(p)
			if sinkSet.OverlapsPrefix(p) && longestParkedRoute(sink, p.Addr()) < 0 {
				t.Fatalf("%s overlaps a sink route without starting in it", p)
			}
			if sinkBits := longestParkedRoute(sink, p.Addr()); sinkBits > p.Bits() {
				t.Fatalf("%s is wider than its sink route /%d", p, sinkBits)
			}
		}
		want.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
		want.AddPrefix(netip.MustParsePrefix("::/0"))
		for _, server := range servers {
			want.Remove(server)
		}
		if lanDirect {
			for _, prefix := range direct {
				want.RemovePrefix(prefix)
			}
		}
		actualSet, _ := actual.IPSet()
		wantSet, _ := want.IPSet()
		if !actualSet.Equal(wantSet) {
			t.Fatalf("LAN direct %t: unexpected tunnel coverage", lanDirect)
		}
		for _, addr := range addresses {
			if !addr.IsValid() {
				continue
			}
			sinkBits := longestParkedRoute(sink, addr)
			tunBits := longestParkedRoute(routes, addr)
			server := addr == servers[0] || addr == servers[1]
			wantTunnel := !server && !(lanDirect && longestParkedRoute(direct, addr) >= 0)
			if (tunBits >= 0) != wantTunnel || (wantTunnel && tunBits < sinkBits) {
				t.Fatalf("%s, LAN direct %t: sink /%d tunnel /%d, want tunnel %t", addr, lanDirect, sinkBits, tunBits, wantTunnel)
			}
			if want := longestParkedRoute(parkedLAN, addr) < 0; (sinkBits >= 0) != want {
				t.Fatalf("%s: sink /%d, want covered %t", addr, sinkBits, want)
			}
		}
	}
}

func longestParkedRoute(routes []netip.Prefix, addr netip.Addr) int {
	best := -1
	for _, prefix := range routes {
		if prefix.Contains(addr) {
			best = max(best, prefix.Bits())
		}
	}
	return best
}

// One silent lookup answers for the rest of a pool; a name that only failed does not.
func TestAPoolStopsAskingASilentResolver(t *testing.T) {
	var asked []string
	lookup := untilResolverSilent(func(_ context.Context, host string) ([]net.IP, error) {
		asked = append(asked, host)
		switch host {
		case "unknown.example":
			return nil, errors.New("no such host")
		case "silent.example":
			return nil, fmt.Errorf("%w: timeout", errResolverSilent)
		}
		return []net.IP{net.IPv4(203, 0, 113, 2)}, nil
	})
	for _, host := range []string{"unknown.example", "found.example", "silent.example", "late.example", "later.example"} {
		ips, err := lookup(t.Context(), host)
		if (err == nil) != (host == "found.example") || (len(ips) == 1) != (err == nil) {
			t.Errorf("lookup of %s = %v, %v", host, ips, err)
		}
	}
	if want := []string{"unknown.example", "found.example", "silent.example"}; !slices.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}
}
