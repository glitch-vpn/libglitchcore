//go:build with_gvisor && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"errors"
	"log"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	tun "github.com/metacubex/sing-tun"
)

// A test's device has no adapter behind it, so its routes are not in the
// system's table.
func init() { newRouteReader = func() (routeReader, error) { return nil, nil } }

// tableRead is what one read of the route table gives.
type tableRead int

const (
	readWhole tableRead = iota
	readMissing
	readFailed
)

// fakeRouteTable answers the watch of every tunnel opened in the test.
type fakeRouteTable struct {
	mu     sync.Mutex
	script []tableRead // the last one repeats
	reads  int
	whole  map[netip.Prefix]bool
	gone   netip.Prefix // what readMissing lacks
}

func useRouteTable(t *testing.T, script ...tableRead) *fakeRouteTable {
	t.Helper()
	options := tunnelOptions(runtime.GOOS, tunnelSpec{ipv6: true}, -1)
	routes, err := options.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatal(err)
	}
	table := &fakeRouteTable{script: script, whole: map[netip.Prefix]bool{}, gone: routes[0]}
	for _, route := range routes {
		table.whole[route] = true
	}
	reader, interval := newRouteReader, tunnelWatchInterval
	newRouteReader = func() (routeReader, error) { return table.read, nil }
	tunnelWatchInterval = 5 * time.Millisecond
	t.Cleanup(func() { newRouteReader, tunnelWatchInterval = reader, interval })
	return table
}

func (f *fakeRouteTable) read() (map[netip.Prefix]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.script[min(f.reads, len(f.script)-1)]
	f.reads++
	switch now {
	case readFailed:
		return nil, errors.New("no table")
	case readMissing:
		present := map[netip.Prefix]bool{}
		for route := range f.whole {
			present[route] = route != f.gone
		}
		return present, nil
	}
	return f.whole, nil
}

func (f *fakeRouteTable) then(script ...tableRead) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script, f.reads = script, 0
}

func (f *fakeRouteTable) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

func (f *fakeRouteTable) waitReads(t *testing.T, reads int) {
	t.Helper()
	waitFor(t, "the route table to be read", func() bool { return f.count() >= reads })
}

// watchedController runs a connected session over an open tunnel.
func watchedController(t *testing.T) *CoreController {
	t.Helper()
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) {
		return channelTun{ep: channel.New(8, 1500, "")}, nil
	})
	x := &CoreController{}
	if err := openAdapterTunnel(x); err != nil {
		t.Fatal(err)
	}
	x.standIn("mihomo", 0).connectedAtUnixMs.Store(1)
	t.Cleanup(x.closeCurrent)
	return x
}

// settled waits out whatever holds the core.
func (x *CoreController) settled() {
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	x.turn.Lock()
	defer x.turn.Unlock()
}

const heardTunnelLost = "502 [mihomo] Tunnel lost: its routes are gone"

func TestTunnelWatch_ALostRouteEndsTheSession(t *testing.T) {
	for name, script := range map[string][]tableRead{
		"at once":              {readMissing},
		"later":                {readWhole, readMissing, readWhole, readMissing},
		"around a failed read": {readMissing, readFailed, readMissing, readWhole},
	} {
		t.Run(name, func(t *testing.T) {
			heard := recordReplay(t)
			useRouteTable(t, script...)
			x := watchedController(t)
			heard.require(t, heardTunnelLost)
			x.settled()
			if x.current.Load() != nil || x.tunnel != nil {
				t.Error("the session is still up")
			}
			requireAdapterFree(t)
			serviceIPC := useServiceIPC
			useServiceIPC = false
			t.Cleanup(func() { useServiceIPC = serviceIPC })
			if x.replaySession() {
				t.Error("a replay found a session")
			}
			heard.require(t, heardTunnelLost, "511 ")
		})
	}
}

func TestTunnelWatch_KeepsASessionThatMissedNoTwoReads(t *testing.T) {
	for name, script := range map[string][]tableRead{
		"back by the next read": {readMissing, readWhole, readMissing, readWhole},
		"reads that fail":       {readMissing, readFailed, readFailed, readFailed},
	} {
		t.Run(name, func(t *testing.T) {
			heard := recordReplay(t)
			table := useRouteTable(t, script...)
			x := watchedController(t)
			table.waitReads(t, len(script)+3)
			x.settled()
			heard.require(t)
			if x.current.Load() == nil {
				t.Error("the session ended")
			}
			x.closeCurrent()
			reads := table.count()
			time.Sleep(10 * 5 * time.Millisecond)
			if now := table.count(); now > reads+1 {
				t.Errorf("a closed tunnel's routes were read %d more times", now-reads)
			}
		})
	}
}

// A replay asked for while the lost tunnel closes is owed the empty snapshot.
func TestTunnelWatch_SettlesAReplayOwed(t *testing.T) {
	heard := recordReplay(t)
	table := useRouteTable(t, readWhole)
	x := watchedController(t)
	x.current.Load().run = closingRun(func() { x.replaySession() })
	table.then(readMissing)
	heard.require(t, heardTunnelLost, "511 ")
}

// logHook is called with each line of the core's log, on the goroutine that
// writes it.
type logHook func(line string)

func (h logHook) Write(p []byte) (int, error) {
	h(string(p))
	return len(p), nil
}

// The session is gone a moment before its loss is told: whoever attaches then,
// or an earlier start that returns, does not settle it as a session that ended
// with no error.
func TestTunnelWatch_TheLossComesBeforeTheEmptySnapshot(t *testing.T) {
	heard := recordReplay(t)
	table := useRouteTable(t, readWhole)
	x := watchedController(t)
	writer := log.Writer()
	t.Cleanup(func() { log.SetOutput(writer) })
	log.SetOutput(logHook(func(line string) {
		if !strings.Contains(line, "[mihomo] stopped") {
			return
		}
		if x.current.Load() != nil {
			t.Error("the session is not gone yet")
		}
		if !x.replaySession() {
			t.Error("the replay found nothing that ends")
		}
		x.turn.Lock()
		defer x.turn.Unlock()
		x.settle()
	}))
	table.then(readMissing)
	heard.require(t, heardTunnelLost, "511 ")
	x.settled()
	heard.require(t, heardTunnelLost, "511 ")
}

// The watch waits for the core with its loss while a stop is asked for.
func TestTunnelWatch_AStopReportsForItself(t *testing.T) {
	want := []string{"503 [mihomo] Disconnecting", "504 [mihomo] Disconnected"}
	t.Run("before the end", func(t *testing.T) {
		heard := recordReplay(t)
		table := useRouteTable(t, readWhole)
		x := watchedController(t)
		func() {
			x.coreMutex.Lock()
			defer x.coreMutex.Unlock()
			table.then(readMissing)
			table.waitReads(t, 2)
			if result := x.stopSession("mihomo"); result != glitchCoreResultSuccess {
				t.Fatalf("stop = %d", result)
			}
		}()
		heard.require(t, want...)
		x.settled()
		heard.require(t, want...)
	})
	t.Run("while the tunnel closes", func(t *testing.T) {
		heard := recordReplay(t)
		table := useRouteTable(t, readWhole)
		x := watchedController(t)
		x.current.Load().run = closingRun(func() {
			if result := x.stopSession("mihomo"); result != glitchCoreResultSuccess {
				t.Errorf("stop = %d", result)
			}
		})
		table.then(readMissing)
		heard.require(t, want...)
		x.settled()
		heard.require(t, want...)
	})
}

func TestTunnelWatch_AStartWhileTheTunnelClosesHearsNoLoss(t *testing.T) {
	heard := recordReplay(t)
	table := useRouteTable(t, readWhole)
	x := watchedController(t)
	var mark int64
	accepted := make(chan func(), 1)
	x.current.Load().run = closingRun(func() {
		var done func()
		var err error
		if mark, _, done, err = x.beginStart(engineStart{engine: "mihomo"}, 0); err != nil {
			t.Error(err)
			done = func() {}
		}
		accepted <- done
	})
	table.then(readMissing)
	var done func()
	select {
	case done = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("the lost tunnel did not close")
	}
	x.settled()
	x.finishStart(x.standIn("mihomo", mark), nil)
	done()
	heard.require(t, "500 [mihomo] Connecting", "501 [mihomo] Connected", "511 mihomo")
}

// A tunnel can be lost between its opening and the report of its start.
func TestTunnelWatch_AStartOnALostTunnelDoesNotConnect(t *testing.T) {
	heard := recordReplay(t)
	x := watchedController(t)
	x.current.Store(nil)
	mark, _, done, err := x.beginStart(engineStart{engine: "mihomo"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := x.standIn("mihomo", mark)
	x.endLostTunnel(x.tunnel)
	x.finishStart(s, nil)
	done()
	heard.require(t, "500 [mihomo] Connecting", heardTunnelLost)
}

func TestTunnelWatch_AnEarlierTunnelsLossLeavesTheNext(t *testing.T) {
	heard := recordReplay(t)
	x := watchedController(t)
	earlier := x.tunnel
	x.closeCurrent()
	if err := openAdapterTunnel(x); err != nil {
		t.Fatal(err)
	}
	next := x.standIn("mihomo", x.sessionGen.Load())
	earlier.lost()
	heard.require(t)
	if x.current.Load() != next || x.tunnel == nil {
		t.Error("the next session ended")
	}
}

func TestTunnelWatch_NamesTheRoutesTheOptionsAdd(t *testing.T) {
	options := tunnelOptions("windows", tunnelSpec{}, -1)
	want, err := options.BuildAutoRouteRanges(false)
	if err != nil || !slices.Contains(want, netip.MustParsePrefix("64.0.0.0/2")) {
		t.Fatalf("routes %v, %v", want, err)
	}
	present := map[netip.Prefix]bool{}
	for _, route := range want {
		present[route] = true
	}
	if !hasEvery(present, want) {
		t.Error("a whole table misses a route")
	}
	for _, route := range want {
		delete(present, route)
		if hasEvery(present, want) {
			t.Errorf("%s is not missed", route)
		}
		present[route] = true
	}
}
