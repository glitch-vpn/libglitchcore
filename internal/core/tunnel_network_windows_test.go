//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"testing"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// An adapter is asked for its own IPv6: another one's says nothing of it, as
// IPv6 is switched off on each apart.
func TestAdapterHasIPv6_IsTheAdaptersOwn(t *testing.T) {
	rows, err := winipcfg.GetIPInterfaceTable(windows.AF_INET6)
	if err != nil {
		t.Fatal(err)
	}
	withIPv6 := map[winipcfg.LUID]bool{}
	for i := range rows {
		withIPv6[rows[i].InterfaceLUID] = true
	}
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeAllInterfaces)
	if err != nil {
		t.Fatal(err)
	}
	for _, adapter := range adapters {
		if got := adapterHasIPv6(adapter.LUID); got != withIPv6[adapter.LUID] {
			t.Errorf("an adapter of type %d has IPv6 = %v, the system's table says %v", adapter.IfType, got, withIPv6[adapter.LUID])
		}
	}
}
