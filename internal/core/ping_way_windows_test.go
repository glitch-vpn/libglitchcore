package core

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const notMeasured = "not_measured"

// measuredBy has the pings of this process measured by measure in place of the
// engines, with no tunnel and no block on the machine.
func measuredBy(t *testing.T, measure func(ctx context.Context, req pinger.Request, onResult func(pinger.Result))) {
	t.Helper()
	original, stands, stored := measurePingLinks, tunnelStands, trafficBlockStored
	t.Cleanup(func() { measurePingLinks, tunnelStands, trafficBlockStored = original, stands, stored })
	tunnelStands = func() bool { return false }
	trafficBlockStored = nil
	measurePingLinks = func(ctx context.Context, req pinger.Request, _ func(context.Context, string, string) (*pinger.Dialer, error), onResult func(pinger.Result)) []pinger.Result {
		measure(ctx, req, onResult)
		return nil
	}
}

func TestAPingLeavesByTheAdapterOnlyPastATunnel(t *testing.T) {
	past := false
	measuredBy(t, func(_ context.Context, req pinger.Request, _ func(pinger.Result)) { past = req.Way != nil })
	for name, c := range map[string]struct {
		tunnel, starting, want bool
	}{
		"no tunnel":             {},
		"a tunnel":              {tunnel: true, want: true},
		"a session that starts": {starting: true, want: true},
	} {
		ctl := &CoreController{}
		if c.starting {
			ctl.starts.begin(engineStart{})
		}
		replaceController(t, ctl)
		tunnelStands = func() bool { return c.tunnel }
		if measurePingsHere(context.Background(), context.Background(), pinger.Request{}, func(pinger.Result) {}); past != c.want {
			t.Errorf("%s: past the tunnel %v", name, past)
		}
	}
}

func TestAStartEndsAPingAndCallsNoServerDead(t *testing.T) {
	measuredBy(t, func(ctx context.Context, _ pinger.Request, onResult func(pinger.Result)) {
		onResult(pinger.Result{Index: 1, Alive: true})
		endPings()
		<-ctx.Done()
		onResult(pinger.Result{Index: 0, Error: "context canceled"})
	})
	var came []int
	measurePingsHere(context.Background(), untilNextStart.Load(), pinger.Request{Links: []string{"a", "b"}}, func(result pinger.Result) { came = append(came, result.Index) })
	if !slices.Equal(came, []int{1}) {
		t.Errorf("results of %v", came)
	}
}

func TestAPingedServersNameIsTheDevicesToFind(t *testing.T) {
	noSuchName := errors.New("no such name")
	lookup, hosts := lookupServer, hostsFileAddresses
	t.Cleanup(func() { lookupServer, hostsFileAddresses = lookup, hosts })
	for name, c := range map[string]struct {
		host    string
		a, aaaa error
		inHosts []net.IP
		want    string // "" for not measured
		asked   int
	}{
		"IPv4":                 {want: "127.0.0.1", asked: 1},
		"IPv6 alone":           {a: noSuchName, want: "::1", asked: 2},
		"no such name":         {a: noSuchName, aaaa: noSuchName, asked: 2},
		"nobody answers":       {a: errResolverSilent, asked: 1},
		"no network to ask on": {a: errNoPhysicalDefault, aaaa: errNoPhysicalDefault, asked: 2},
		"in the hosts file":    {inHosts: []net.IP{net.IPv4(127, 0, 0, 7)}, want: "127.0.0.7"},
		"short, in the file":   {host: "nas", inHosts: []net.IP{net.IPv6loopback}, want: "::1"},
		"short":                {host: "nas"},
	} {
		asked := 0
		hostsFileAddresses = func(context.Context, string, string) ([]net.IP, error) {
			if c.inHosts == nil {
				return nil, noSuchName
			}
			return c.inHosts, nil
		}
		lookupServer = func(_ context.Context, _ string, record uint16) ([]net.IP, error) {
			asked++
			if record == dns.TypeA {
				return []net.IP{net.IPv4(127, 0, 0, 1)}, c.a
			}
			return []net.IP{net.IPv6loopback}, c.aaaa
		}
		address, _, err := wayOutside(context.Background(), cmp.Or(c.host, "server.test"))
		if c.want == "" && !errors.Is(err, pinger.ErrNotMeasured) || c.want != "" && (err != nil || address.String() != c.want) || asked != c.asked {
			t.Errorf("%s: %v, %v, asked %d times", name, address, err, asked)
		}
	}
	for _, host := range []string{"127.0.0.1", "::1", "localhost"} {
		if address, name, err := wayOutside(context.Background(), host); err != nil || name != "" || !address.IsLoopback() {
			t.Errorf("%s: %v on %q, %v", host, address, name, err)
		}
	}
}

func TestAPingsSocketIsBoundOrNotOpened(t *testing.T) {
	previous := adapterOutside
	t.Cleanup(func() { adapterOutside = previous })
	for _, host := range []string{"192.0.2.1", "2001:db8::1", "192.168.1.7"} {
		adapterOutside = func(netip.Addr) (string, error) { return "Ethernet", nil }
		if address, name, err := wayOutside(context.Background(), host); err != nil || name != "Ethernet" || address.String() != host {
			t.Errorf("%s: %v on %q, %v", host, address, name, err)
		}
		adapterOutside = func(netip.Addr) (string, error) { return "", errNoPhysicalDefault }
		if _, _, err := wayOutside(context.Background(), host); !errors.Is(err, pinger.ErrNotMeasured) {
			t.Errorf("%s with no adapter: %v", host, err)
		}
	}
}

func TestTheHostsFileIsReadWithoutAskingAnyone(t *testing.T) {
	if ips, err := hostsFileAddresses(context.Background(), "ip", "no-such-server.test"); err == nil || !strings.Contains(err.Error(), errors.ErrUnsupported.Error()) {
		t.Errorf("%v, %v", ips, err)
	}
}
