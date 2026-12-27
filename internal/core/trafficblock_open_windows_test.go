//go:build windows

package core

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
)

func TestOpenConnectionsAreReadFromTheSystem(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		connection, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		open, err := readTCPConnections()
		if err != nil {
			t.Fatal(err)
		}
		want := openConnection{
			Local:   netip.MustParseAddrPort(connection.LocalAddr().String()),
			Remote:  netip.MustParseAddrPort(connection.RemoteAddr().String()),
			Process: uint32(os.Getpid()),
		}
		if !slices.Contains(open, want) {
			t.Errorf("%v is not among the %d open connections", want, len(open))
		}
	}
}

// openOutside is a connection of a browser's that is open outside the tunnel.
func openOutside(port uint16) openConnection {
	return openConnection{
		Local:  netip.AddrPortFrom(netip.MustParseAddr("192.0.2.5"), port),
		Remote: netip.MustParseAddrPort("203.0.113.1:443"),
	}
}

// No test but the one of real packets opens the filtering engine.
func init() { layOpenConnections = func([]openConnection) error { return nil } }

// useFakeOpenConnections makes *open the system's connections and counts the
// sets laid for them, each of which ends with *refusal.
func useFakeOpenConnections(t *testing.T) (open *[]openConnection, laid *[][]openConnection, refusal *error) {
	t.Helper()
	open, laid, refusal = new([]openConnection), new([][]openConnection), new(error)
	previousRead, previousLay := readOpenConnections, layOpenConnections
	readOpenConnections = func() ([]openConnection, error) { return *open, nil }
	layOpenConnections = func(connections []openConnection) error {
		*laid = append(*laid, connections)
		return *refusal
	}
	trafficBlockMu.Lock()
	previousHeld := trafficBlockHeldConnections
	trafficBlockHeldConnections = heldConnections{}
	trafficBlockMu.Unlock()
	t.Cleanup(func() {
		readOpenConnections, layOpenConnections = previousRead, previousLay
		trafficBlockMu.Lock()
		trafficBlockHeldConnections = previousHeld
		trafficBlockMu.Unlock()
	})
	return open, laid, refusal
}

// The switch holds the open connections once more after its filters are written,
// and the watcher follows those still open for as long as the switch is on.
func TestOpenConnectionsAreHeldWhileTheSwitchIsOn(t *testing.T) {
	open, laid, refusal := useFakeOpenConnections(t)
	turn := useFakeSwitch(t, &fakeReplaceFilters{})
	one, two := openOutside(1), openOutside(2)
	at := func(moment string, want ...[]openConnection) {
		t.Helper()
		if !slices.EqualFunc(*laid, want, slices.Equal) {
			t.Errorf("%s: laid %v, want %v", moment, *laid, want)
		}
		*laid = nil
	}
	*open = []openConnection{two, one}
	checkTrafficBlock()
	at("the switch is off")
	if err := turn(true, nil); err != nil {
		t.Fatal(err)
	}
	at("the switch goes on", []openConnection{one, two})

	trafficBlockMu.Lock()
	blockAdapter.rulesReady = true
	trafficBlockMu.Unlock()
	*open = []openConnection{one, two}
	checkTrafficBlock()
	at("nothing changed")
	*open = []openConnection{two}
	*refusal = errors.New("refused")
	checkTrafficBlock()
	at("one has ended, and the engine refuses", []openConnection{two})
	*refusal = nil
	checkTrafficBlock()
	at("the engine takes it", []openConnection{two})

	if err := turn(false, nil); err != nil {
		t.Fatal(err)
	}
	*open = nil
	checkTrafficBlock()
	at("the switch went off")
}
