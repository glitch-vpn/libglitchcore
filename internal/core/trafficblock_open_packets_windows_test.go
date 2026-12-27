//go:build windows && wfpblock

package core

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const holdForSiteVariable = "GLITCH_TEST_HOLD_SITE"

// A connection older than the block sends nothing once the block is on, with the
// service that laid the filters gone, and Windows ends it for its program.
// Another process stands for the service: it holds the connections and exits.
//
// Windows' packet monitor counts at the network card, so the connections go to
// a public address, or to the ones GLITCH_TEST_SITES names: a runner of the
// workflow has no IPv6 of its own. The block holds those addresses alone.
func TestWFPOpenConnectionsSendNothing(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	if site := os.Getenv(holdForSiteVariable); site != "" {
		holdConnectionsTo(t, netip.MustParseAddrPort(site))
		return
	}
	if present, err := trafficBlockProviderPresent(); err != nil || present {
		t.Fatalf("this machine has a traffic block: %t, %v", present, err)
	}
	t.Cleanup(func() {
		if err := deleteTrafficBlock(); err != nil {
			t.Error(err)
		}
	})
	sites := os.Getenv("GLITCH_TEST_SITES")
	if sites == "" {
		sites = "1.1.1.1:443"
	}
	for _, text := range strings.Split(sites, ",") {
		t.Run(text, func(t *testing.T) { checkOlderConnectionsSendNothing(t, netip.MustParseAddrPort(text)) })
	}
}

func holdConnectionsTo(t *testing.T, site netip.AddrPort) {
	readOpenConnections = func() ([]openConnection, error) {
		open, err := readTCPConnections()
		return slices.DeleteFunc(open, func(c openConnection) bool { return c.Remote != site }), err
	}
	layOpenConnections = layOpenConnectionsWFP
	holdOpenConnections(outsideTunnelSpec{})
	if len(trafficBlockHeldConnections.connections) == 0 {
		t.Fatal("no connection is held")
	}
}

// withBlockEngine runs fn in one transaction of a session of its own.
func withBlockEngine(t *testing.T, fn func(engine windows.Handle) error) error {
	t.Helper()
	engine, err := openStaticWFP()
	if err != nil {
		t.Fatal(err)
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	return wfpTxn(engine, func() error { return fn(engine) })
}

func checkOlderConnectionsSendNothing(t *testing.T, site netip.AddrPort) {
	const connections, rounds = 100, 3
	var filters []outsideTunnelFilter
	for _, filter := range outsideTunnelFilters(outsideTunnelSpec{}) {
		if filter.Name == "block all" && strings.HasSuffix(filter.Layer, "6") == site.Addr().Is6() {
			filter.Conditions = []outsideTunnelCondition{{Field: "remoteAddr", Text: hostPrefix(site.Addr())}}
			filters = append(filters, filter)
		}
	}
	open := func() net.Conn {
		t.Helper()
		connection, err := net.DialTimeout("tcp", site.String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return connection
	}
	permitted, blocked := bytes.Repeat([]byte("permitted "), 20), bytes.Repeat([]byte("blocked "), 20)
	stopCapture := capturePackets(t, site)

	first := open()
	_, _ = first.Write(permitted)
	time.Sleep(200 * time.Millisecond)
	_ = first.Close()
	var stood atomic.Int32
	for range rounds {
		var older []net.Conn
		for range connections {
			older = append(older, open())
		}
		if err := withBlockEngine(t, func(engine windows.Handle) error {
			return addTrafficBlockProvider(engine, trafficBlockRecord{Present: true, Choice: true})
		}); err != nil {
			t.Fatal(err)
		}
		service := exec.Command(os.Args[0], "-test.run=^TestWFPOpenConnectionsSendNothing$")
		service.Env = append(os.Environ(), holdForSiteVariable+"="+site.String())
		if out, err := service.CombinedOutput(); err != nil {
			t.Fatalf("hold the connections: %v: %s", err, out)
		}
		lift, err := layDynamicFilters(filters)
		if err != nil {
			t.Fatal(err)
		}
		var done sync.WaitGroup
		for i, connection := range older {
			done.Add(1)
			go func() {
				defer done.Done()
				time.Sleep(time.Duration(i) * 10 * time.Millisecond)
				_, _ = connection.Write(blocked)
				_, _ = connection.Write(blocked)
				_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
				if _, err := connection.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
					stood.Add(1)
				}
			}()
		}
		done.Wait()
		lift()
		if err := deleteTrafficBlock(); err != nil {
			t.Fatal(err)
		}
		for _, connection := range older {
			_ = connection.Close()
		}
	}
	capture := stopCapture()
	if !bytes.Contains(capture, permitted) {
		t.Fatal("the capture does not show what was sent before the block, so the check below shows nothing")
	}
	if left := bytes.Count(capture, blocked); left != 0 {
		t.Errorf("%d packets with data left on %d connections older than the block", left, connections*rounds)
	}
	// Windows ends most at once, and the rest as their packets go unanswered.
	if most := int32(connections * rounds / 4); stood.Load() > most {
		t.Errorf("%d of %d connections older than the block were not ended in 5 s, want at most %d", stood.Load(), connections*rounds, most)
	}
}

// The block writes and deletes the open connections' filters with its own. The
// transaction is aborted, so none of it takes effect on the machine.
func TestWFPBlockHoldsTheOpenConnections(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	open, _, _ := useFakeOpenConnections(t)
	previousStart := serviceStartsAutomatically
	serviceStartsAutomatically = func() (bool, error) { return true, nil }
	t.Cleanup(func() { serviceStartsAutomatically = previousStart })
	overIPv6 := openConnection{Local: netip.MustParseAddrPort("[2001:db8:1::5]:1"), Remote: netip.MustParseAddrPort("[2001:db8:2::1]:443")}
	spec := outsideTunnelSpec{ServiceSID: "S-1-5-80-1-2-3-4-5"}
	var pin runtime.Pinner
	defer pin.Unpin()
	users := map[string]*userSD{}

	aborted := errors.New("aborted")
	err := withBlockEngine(t, func(engine windows.Handle) error {
		held := func(moment string, want ...windows.GUID) {
			t.Helper()
			for i := range len(want) + 1 {
				filter, err := readFilterByKey(engine, trafficBlockFilterGUID(trafficBlockGUIDOpen, i))
				if err != nil {
					t.Fatal(err)
				}
				var layer uint32
				if i < len(want) {
					layer = want[i].Data1
				}
				if filter.LayerKey.Data1 != layer || filter.Flags&(fwpmFilterFlagPersistent|fwpmFilterFlagBoottime) != 0 {
					t.Errorf("%s: filter %d is on layer %#x with flags %#x, want layer %#x", moment, i, filter.LayerKey.Data1, filter.Flags, layer)
				}
			}
		}
		*open = []openConnection{openOutside(1), openOutside(2), overIPv6}
		if err := writeTrafficBlock(engine, spec, trafficBlockRecord{}, users, &pin); err != nil {
			return err
		}
		held("the block is written", layerOutboundTransportV4, layerOutboundTransportV4, layerOutboundTransportV6)
		*open = []openConnection{overIPv6}
		if err := writeTrafficBlock(engine, spec, trafficBlockRecord{}, users, &pin); err != nil {
			return err
		}
		held("it is written again", layerOutboundTransportV6)
		if err := deleteOutsideTunnelObjects(engine); err != nil {
			return err
		}
		held("it is deleted")
		return aborted
	})
	if !errors.Is(err, aborted) {
		t.Fatal(err)
	}
}

// capturePackets records what passes the network cards to and from the site,
// until the function it returns is called.
func capturePackets(t *testing.T, site netip.AddrPort) (stop func() []byte) {
	t.Helper()
	monitor := func(arguments ...string) {
		t.Helper()
		if out, err := exec.Command("pktmon", arguments...).CombinedOutput(); err != nil {
			t.Fatalf("pktmon %v: %v: %s", arguments, err, out)
		}
	}
	recorded := filepath.Join(t.TempDir(), "packets.etl")
	monitor("filter", "remove")
	monitor("filter", "add", "site", "-i", site.Addr().String(), "-p", strconv.Itoa(int(site.Port())))
	monitor("start", "--capture", "--comp", "nics", "--pkt-size", "0", "--file-name", recorded)
	stopped := false
	halt := func() {
		if !stopped {
			stopped = true
			monitor("stop")
			monitor("filter", "remove")
		}
	}
	t.Cleanup(halt)
	return func() []byte {
		t.Helper()
		halt()
		readable := recorded + ".pcapng"
		monitor("etl2pcap", recorded, "--out", readable)
		capture, err := os.ReadFile(readable)
		if err != nil {
			t.Fatal(err)
		}
		return capture
	}
}
