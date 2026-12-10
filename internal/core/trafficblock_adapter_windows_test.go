package core

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestTrafficBlockUplinkRouteRequiresIPv4Gateway(t *testing.T) {
	for _, tc := range []struct {
		name, destination, gateway string
		origin                     winipcfg.RouteOrigin
		want                       bool
	}{
		{"DHCP IPv4 default", "0.0.0.0/0", "192.0.2.1", winipcfg.RouteOriginDHCP, true},
		{"manual IPv4 default", "0.0.0.0/0", "192.0.2.1", winipcfg.RouteOriginManual, true},
		{"manual IPv6 default", "::/0", "fe80::1", winipcfg.RouteOriginManual, false},
		{"advertised IPv6 default", "::/0", "fe80::1", winipcfg.RouteOriginRouterAdvertisement, false},
		{"advertised origin", "0.0.0.0/0", "192.0.2.1", winipcfg.RouteOriginRouterAdvertisement, false},
		{"on-link default", "0.0.0.0/0", "0.0.0.0", winipcfg.RouteOriginManual, false},
		{"specific route", "198.51.100.0/24", "192.0.2.1", winipcfg.RouteOriginManual, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := winipcfg.MibIPforwardRow2{Origin: tc.origin}
			if err := route.DestinationPrefix.SetPrefix(netip.MustParsePrefix(tc.destination)); err != nil {
				t.Fatal(err)
			}
			if err := route.NextHop.SetAddr(netip.MustParseAddr(tc.gateway)); err != nil {
				t.Fatal(err)
			}
			if got := trafficBlockUplinkRoute(route); got != tc.want {
				t.Errorf("uplink route = %t, want %t", got, tc.want)
			}
		})
	}
}
