//go:build windows

package core

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// fakeOlderFlows gives blockOlderFlows two sockets over a fake engine.
func fakeOlderFlows(t *testing.T) (block func() (func(), error), sessions *[]*fakeFilterSession, refuseAt *int) {
	t.Helper()
	sessions, refuseAt = useFakeFilterSessions(t)
	open, _, _ := useFakeOpenConnections(t)
	*open = nil
	previous := readUDPSockets
	readUDPSockets = func() ([]openConnection, error) {
		return []openConnection{{Local: netip.MustParseAddrPort("0.0.0.0:50000")}, {Local: netip.MustParseAddrPort("0.0.0.0:50001")}}, nil
	}
	t.Cleanup(func() { readUDPSockets = previous })
	return func() (func(), error) {
		return blockOlderFlows([]netip.Addr{netip.MustParseAddr("192.168.1.5")}, func(_ uint32, local, _ netip.AddrPort) bool { return local.Port() == 50000 })
	}, sessions, refuseAt
}

func TestOlderFlowsAreLetGoByTheLiftOrByThemselves(t *testing.T) {
	for _, lifted := range []bool{true, false} {
		block, sessions, _ := fakeOlderFlows(t)
		synctest.Test(t, func(t *testing.T) { checkOlderFlowsGo(t, block, sessions, lifted) })
	}
}

func checkOlderFlowsGo(t *testing.T, block func() (func(), error), sessions *[]*fakeFilterSession, lifted bool) {
	t.Helper()
	lift, err := block()
	if err != nil {
		t.Fatal(err)
	}
	if len(*sessions) != 1 || (*sessions)[0].flags != fwpmSessionFlagDynamic || len((*sessions)[0].effect) == 0 {
		t.Fatal("the blocks do not stand in one dynamic session")
	}
	session := (*sessions)[0]
	time.Sleep(olderFlowsBlockedFor - time.Second)
	if session.closed {
		t.Error("the blocks went before their time")
	}
	if lifted {
		lift()
	} else {
		time.Sleep(time.Second)
		synctest.Wait()
	}
	lift()
	if !session.closed || len(session.effect) != 0 {
		t.Errorf("something stands afterwards, lifted %t", lifted)
	}
}

func TestOlderFlowsThatCannotBeBlockedLeaveNothing(t *testing.T) {
	block, sessions, refuseAt := fakeOlderFlows(t)
	*refuseAt = 5
	lift, err := block()
	if err == nil {
		t.Error("the refusal is not told")
	}
	lift()
	if session := (*sessions)[0]; !session.closed || len(session.effect) != 0 {
		t.Error("something stands after the engine refused a filter")
	}
}

func TestOlderFlowsPastTheMostGoOn(t *testing.T) {
	_, sessions, _ := fakeOlderFlows(t)
	readUDPSockets = func() (sockets []openConnection, _ error) {
		for port := range uint16(mostOlderFlows + 500) {
			sockets = append(sockets, openConnection{Local: netip.AddrPortFrom(netip.IPv4Unspecified(), port+1)})
		}
		return sockets, nil
	}
	lift, err := blockOlderFlows([]netip.Addr{netip.MustParseAddr("192.168.1.5")}, func(uint32, netip.AddrPort, netip.AddrPort) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer lift()
	most := len(olderFlowFilters([]openConnection{{Local: netip.MustParseAddrPort("192.168.1.5:1")}}, "S-1-5-80-1-2-3-4-5")) + 2*(mostOlderFlows-1)
	if laid := len((*sessions)[0].effect); laid != most {
		t.Errorf("%d filters, want %d", laid, most)
	}
}

// The act drops the IPv4 connections and blocks the IPv6 ones.
func TestOlderConnectionsOfBothFamiliesEnd(t *testing.T) {
	_, sessions, _ := fakeOlderFlows(t)
	four := openConnection{Local: netip.MustParseAddrPort("192.168.1.5:50000"), Remote: netip.MustParseAddrPort("203.0.113.1:443")}
	six := openConnection{Local: netip.MustParseAddrPort("[2001:db8:1::5]:50000"), Remote: netip.MustParseAddrPort("[2001:db8:2::1]:443")}
	readOpenConnections = func() ([]openConnection, error) { return []openConnection{four, six}, nil }
	var dropped []netip.AddrPort
	previous := dropTCP4Connection
	dropTCP4Connection = func(_, remote netip.AddrPort) error {
		dropped = append(dropped, remote)
		return nil
	}
	t.Cleanup(func() { dropTCP4Connection = previous })
	lift, err := endFlowsOf(olderChoice{tunnelIndex: 1, routeTo: func(netip.Addr) (uint32, error) { return 1, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer lift()
	if !slices.Equal(dropped, []netip.AddrPort{four.Remote}) {
		t.Errorf("dropped %v, want %v", dropped, four.Remote)
	}
	if len(*sessions) != 1 || len((*sessions)[0].effect) == 0 {
		t.Error("nothing is blocked")
	}
}

func TestReadUDPTableFindsItsOwnSockets(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		bound, err := net.ListenPacket("udp", address)
		if err != nil {
			t.Logf("%s: %v", address, err) // a machine can be without IPv6
			continue
		}
		defer bound.Close()
		sockets, err := readUDPTable()
		if err != nil {
			t.Fatal(err)
		}
		want := openConnection{Local: bound.LocalAddr().(*net.UDPAddr).AddrPort(), Process: uint32(os.Getpid())}
		if !slices.Contains(sockets, want) {
			t.Errorf("%v is not among the %d sockets read", want, len(sockets))
		}
	}
}
