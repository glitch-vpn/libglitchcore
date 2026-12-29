//go:build windows

package core

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

func TestOlderChoice(t *testing.T) {
	const service, app, browser, tunnel, uplink = 7, 8, 9, 21, 22
	choice := olderChoice{
		tunnelIndex:     tunnel,
		tunnelAddresses: []netip.Addr{netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("fdfe:dcba::1")},
		spared:          []uint32{service, app},
		listening:       map[uint16]bool{3389: true},
		routeTo: func(remote netip.Addr) (uint32, error) {
			switch {
			case remote == netip.MustParseAddr("203.0.113.9"):
				return 0, errors.New("no route")
			case remote.IsPrivate(), remote.IsLoopback():
				return uplink, nil
			}
			return tunnel, nil
		},
	}
	for _, row := range []struct {
		name          string
		pid           uint32
		local, remote string
		ends          bool
	}{
		{"a page", browser, "192.168.1.5:50000", "203.0.113.1:443", true},
		{"a page over IPv6", browser, "[2001:db8:1::5]:50000", "[2001:db8::1]:443", true},
		{"the service's own", service, "192.168.1.5:50000", "203.0.113.1:443", false},
		{"a download of the app", app, "192.168.1.5:50000", "203.0.113.1:443", false},
		{"in the tunnel", browser, "198.18.0.1:50000", "203.0.113.1:443", false},
		{"in the tunnel over IPv6", browser, "[fdfe:dcba::1]:50000", "[2001:db8::1]:443", false},
		{"the local network", browser, "192.168.1.5:50000", "192.168.1.9:445", false},
		{"no route", browser, "192.168.1.5:50000", "203.0.113.9:443", false},
		{"loopback", browser, "127.0.0.1:50000", "127.0.0.1:8080", false},
		{"a remote desktop from the internet", browser, "192.168.1.5:3389", "203.0.113.1:50000", false},
		{"a remote desktop's port on the far end", browser, "192.168.1.5:50000", "203.0.113.1:3389", true},
		{"far end unknown", browser, "0.0.0.0:50000", "", true},
		{"far end unknown, the app's", app, "0.0.0.0:50000", "", false},
		{"far end unknown, in the tunnel", browser, "198.18.0.1:50000", "", false},
		{"far end unknown, loopback", browser, "[::1]:50000", "", false},
		{"far end unknown, a listening port", browser, "0.0.0.0:3389", "", false},
	} {
		var remote netip.AddrPort
		if row.remote != "" {
			remote = netip.MustParseAddrPort(row.remote)
		}
		if got := choice.ends(row.pid, netip.MustParseAddrPort(row.local), remote); got != row.ends {
			t.Errorf("%s: ends = %v, want %v", row.name, got, row.ends)
		}
	}
	choice.blind = true
	if choice.ends(browser, netip.MustParseAddrPort("192.168.1.5:50000"), netip.MustParseAddrPort("203.0.113.1:443")) {
		t.Error("ends a connection with half of the computer unread")
	}
}

// It reads this computer and changes nothing.
func TestOlderChoiceReadsTheComputer(t *testing.T) {
	const browser = 1<<32 - 1
	far := netip.MustParseAddrPort("192.0.2.1:443")
	index, err := interfaceTowards(far.Addr())
	if err != nil {
		t.Skipf("no route to the internet: %v", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listening := listener.Addr().(*net.TCPAddr).AddrPort().Port()

	const app = 1<<32 - 2
	appProcesses.add(app)
	appProcesses.add(app)
	appProcesses.remove(app)
	choice := newOlderChoice(index)
	appProcesses.remove(app)

	elsewhere := netip.MustParseAddr("203.0.113.77")
	local := netip.AddrPortFrom(elsewhere, 1)
	if !choice.ends(browser, local, far) {
		t.Error("a connection that would go through the adapter stays")
	}
	if choice.ends(browser, netip.AddrPortFrom(elsewhere, listening), far) {
		t.Error("a port this computer listens on is not spared")
	}
	if choice.ends(windows.GetCurrentProcessId(), local, far) || choice.ends(app, local, far) {
		t.Error("the core's process or the app's is not spared")
	}
	if choice.ends(browser, local, netip.MustParseAddrPort("127.0.0.1:443")) {
		t.Error("loopback is taken for the adapter's")
	}
	if len(choice.tunnelAddresses) == 0 {
		t.Fatal("the adapter has no address")
	}
	if choice.ends(browser, netip.AddrPortFrom(choice.tunnelAddresses[0], 1), far) {
		t.Error("a connection with the adapter's own address is not spared")
	}
	if newOlderChoice(index).ends(app, local, far) == false {
		t.Error("a process that is gone is still spared")
	}
	if newOlderChoice(1<<32-1).ends(browser, local, far) {
		t.Error("something ends with no adapter")
	}
}

func TestOlderConnectionsAreTheSwitchsWhileItIsOn(t *testing.T) {
	acts, _ := countOlderActs(t, nil)
	trafficBlockMu.Lock()
	known, on := trafficBlock.known, trafficBlock.on
	trafficBlock.known, trafficBlock.on = true, true
	trafficBlockMu.Unlock()
	t.Cleanup(func() {
		trafficBlockMu.Lock()
		defer trafficBlockMu.Unlock()
		trafficBlock.known, trafficBlock.on = known, on
	})
	s := newTestSession()
	s.endOlderConnections()
	if *acts != 0 {
		t.Fatal("acted beside the switch")
	}
}
