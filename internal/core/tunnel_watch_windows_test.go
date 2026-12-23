//go:build with_gvisor && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// The traffic block is the user's: it holds the traffic of a session that lost
// its tunnel until the user turns it off.
func TestTunnelWatch_LeavesTheTrafficBlock(t *testing.T) {
	filters := useFakeReplaceFilters(t)
	turn := useFakeSwitch(t, filters)
	if err := turn(true, nil); err != nil {
		t.Fatal(err)
	}
	heard := recordReplay(t)
	useRouteTable(t, readMissing)
	x := watchedController(t)
	heard.require(t, heardTunnelLost)
	x.settled()
	filters.want(t, "switch on")
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	if !heldOn() {
		t.Error("the traffic block went off with the session")
	}
}

func TestRoutesOn_AreTheAdaptersOwn(t *testing.T) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	loopback := netip.MustParsePrefix("127.0.0.0/8")
	for i := range rows {
		if rows[i].DestinationPrefix.Prefix() != loopback {
			continue
		}
		routes, err := routesOn(rows[i].InterfaceLUID)
		if err != nil || !routes[loopback] {
			t.Fatalf("the loopback adapter's routes: %v, %v", routes, err)
		}
		if routes[netip.PrefixFrom(netip.IPv4Unspecified(), 0)] {
			t.Error("another adapter's default route is among them")
		}
		return
	}
	t.Skip("no loopback route in the table")
}
