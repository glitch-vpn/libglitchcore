package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestAPingedServersNameIsTheDevicesToFind(t *testing.T) {
	home := net.IPv4(192, 168, 1, 10)
	for name, c := range map[string]struct {
		ips  []net.IP
		err  error
		want error // nil for an address
	}{
		"a home server":        {ips: []net.IP{home}},
		"no such name":         {err: errNameRefused, want: errNameRefused},
		"nobody answers":       {err: errResolverSilent, want: pinger.ErrNotMeasured},
		"no network to ask on": {err: errNoPhysicalDefault, want: pinger.ErrNotMeasured},
	} {
		deviceSays(t, func(_ context.Context, _ string, record uint16) ([]net.IP, error) {
			if record == dns.TypeAAAA && c.err == nil {
				t.Error("asked for more than it needed")
			}
			return c.ips, c.err
		})
		ips, err := lookUpPingedServer(context.Background(), "server.test")
		if !errors.Is(err, c.want) || c.want == nil && (err != nil || len(ips) != 1 || !ips[0].Equal(home)) {
			t.Errorf("%s: %v, %v", name, ips, err)
		}
	}
}

func TestAPingWindowsLetsNowhereIsNotMeasured(t *testing.T) {
	refuse := filtersRefuse
	t.Cleanup(func() { filtersRefuse = refuse })
	filtersRefuse = func(string, netip.Addr) bool { return true }
	if _, err := pingInterface(netip.MustParseAddr("192.0.2.1")); !errors.Is(err, pinger.ErrNotMeasured) {
		t.Errorf("past the filters: %v", err)
	}
	if name, err := pingInterface(netip.MustParseAddr("127.0.0.1")); err != nil || name != "" {
		t.Errorf("a server on this computer: %q, %v", name, err)
	}
}
