//go:build with_gvisor && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"bytes"
	"errors"
	"log"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	tun "github.com/metacubex/sing-tun"
)

// adapterTun is a tunnel's device: closing it ends the tunnel and not the
// adapter. A Close waits for closeReturns when that is set.
type adapterTun struct {
	channelTun
	closed       *atomic.Int32
	closeReturns chan struct{}
}

func (d adapterTun) Close() error {
	if d.closeReturns != nil {
		<-d.closeReturns
	}
	d.closed.Add(1)
	return nil
}

// openAdapterTunnel claims and opens a tunnel as an engine's start does.
func openAdapterTunnel(x *CoreController) error {
	if err := x.claimTunnel(tunnelSpecOf(engineOpts{}), &tunCopy{fd: -1}); err != nil {
		return err
	}
	return x.tunnel.open(&namedSession{})
}

// Disconnected says that the TUN is still open while the Close a stop gave up
// on has not returned, whichever engine reports it.
func TestReportDisconnected_SaysThatTheTunIsStillOpen(t *testing.T) {
	prev := tunnelCloseWait
	t.Cleanup(func() { tunnelCloseWait = prev })
	tunnelCloseWait = 50 * time.Millisecond
	closeReturns := make(chan struct{})
	var closed atomic.Int32
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) {
		return adapterTun{channelTun: channelTun{ep: channel.New(8, 1500, "")}, closed: &closed, closeReturns: closeReturns}, nil
	})
	var reports []string
	setStatusSink(func(code int32, text string) {
		if code == EngineDisconnected {
			reports = append(reports, text)
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })

	x := &CoreController{}
	if err := openAdapterTunnel(x); err != nil {
		t.Fatal(err)
	}
	x.closeTunnel()
	x.stopping = 3
	x.reportDisconnected("Xray", 1)
	x.reportDisconnected("mihomo", 1)
	close(closeReturns)
	select {
	case <-x.tunClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel did not close")
	}
	x.reportDisconnected("Xray", 1)

	want := []string{"[Xray] Disconnected: TUN still open", "[mihomo] Disconnected: TUN still open", "[Xray] Disconnected"}
	if !slices.Equal(reports, want) {
		t.Fatalf("reports = %q, want %q", reports, want)
	}
}

// A stop gives up on a Close that hangs and reports the tunnel closed. The
// next start, whichever engine it is, must still not open the one adapter
// until that Close has returned.
func TestTunnel_NextAdapterWaitsForALateClose(t *testing.T) {
	prevCloseWait, prevWait := tunnelCloseWait, desktopAdapterWait
	t.Cleanup(func() { tunnelCloseWait, desktopAdapterWait = prevCloseWait, prevWait })
	tunnelCloseWait = 50 * time.Millisecond
	desktopAdapterWait = 10 * time.Second

	closeReturns := make(chan struct{})
	var opened, closed atomic.Int32
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) {
		opened.Add(1)
		return adapterTun{channelTun: channelTun{ep: channel.New(8, 1500, "")}, closed: &closed, closeReturns: closeReturns}, nil
	})

	x := &CoreController{}
	if err := openAdapterTunnel(x); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		x.closeTunnel()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the stop did not give up on a Close that hangs")
	}

	next := make(chan error, 1)
	go func() { next <- openAdapterTunnel(x) }()
	select {
	case <-next:
		t.Fatalf("the next adapter was opened (%d opened) while the last one's Close had not returned", opened.Load())
	case <-time.After(300 * time.Millisecond):
	}

	close(closeReturns)
	select {
	case err := <-next:
		if err != nil {
			t.Fatalf("the next adapter: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the next adapter was not opened after the Close returned")
	}
	x.closeTunnel()
	if opened.Load() != 2 {
		t.Fatalf("%d adapters opened, want 2", opened.Load())
	}
}

// The tunnel's start and stop each write their steps' durations to the core's
// log, and the lines hold no address, port or host name.
func TestTunnel_LogsTheDurationOfEachStep(t *testing.T) {
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) {
		return channelTun{ep: channel.New(8, 1500, "")}, nil
	})
	var logged bytes.Buffer
	prevWriter, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&logged)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevWriter); log.SetFlags(prevFlags) })

	x := &CoreController{}
	if err := openAdapterTunnel(x); err != nil {
		t.Fatal(err)
	}
	x.closeTunnel()

	out := logged.String()
	for _, step := range []string{
		"[tun] adapter gate waited in ",
		"[tun] adapter opened and configured in ",
		"[tun] stack started in ",
		"[tun] stack closed in ",
		"[tun] device closed in ",
	} {
		if !strings.Contains(out, step) {
			t.Errorf("log lacks %q:\n%s", step, out)
		}
	}
	if leak := regexp.MustCompile(`\d+\.\d+\.\d+\.\d+|:\d|[A-Za-z0-9-]+\.[A-Za-z]{2,}`).FindString(out); leak != "" {
		t.Errorf("log holds %q, which reads as an address, port or host name:\n%s", leak, out)
	}
}

// Every connect opens a device on the one adapter and every stop closes that
// device only: the adapter is created once for the process and is not closed
// by a stop.
func TestTunnel_SessionsShareTheKeptAdapter(t *testing.T) {
	var opened, closed atomic.Int32
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) {
		opened.Add(1)
		return adapterTun{channelTun: channelTun{ep: channel.New(8, 1500, "")}, closed: &closed}, nil
	})
	var adapterCreates atomic.Int32
	adapter := &fakeKeptAdapter{}
	finishCreate := make(chan struct{})
	k := startAdapterKeeper(&desktopAdapterGate, func() (keptAdapter, error) {
		adapterCreates.Add(1)
		<-finishCreate
		return adapter, nil
	})
	desktopKeeper.Store(k)
	t.Cleanup(func() { desktopKeeper.Store(nil); k.close() })

	x := &CoreController{}
	connected := make(chan error, 1)
	go func() { connected <- openAdapterTunnel(x) }()
	select {
	case <-connected:
		t.Error("the first connect opened a device before the adapter was created")
		close(finishCreate)
		return
	case <-time.After(150 * time.Millisecond):
	}
	close(finishCreate)
	if err := <-connected; err != nil {
		t.Fatal(err)
	}
	x.closeTunnel()
	for range 2 {
		if err := openAdapterTunnel(x); err != nil {
			t.Fatal(err)
		}
		x.closeTunnel()
	}
	if opened.Load() != 3 || closed.Load() != 3 {
		t.Fatalf("devices opened %d, closed %d; want 3 and 3", opened.Load(), closed.Load())
	}
	if adapterCreates.Load() != 1 || adapter.closed.Load() != 0 {
		t.Fatalf("adapter created %d times, closed %d; want 1 and 0 across the sessions", adapterCreates.Load(), adapter.closed.Load())
	}
	desktopKeeper.Store(nil)
	k.close()
	if adapter.closed.Load() != 1 {
		t.Fatalf("adapter closed %d times at shutdown, want 1", adapter.closed.Load())
	}
}

// A name another process holds fails the connect with that reason, before a
// device is opened, and leaves the gate free.
func TestTunnel_AHeldAdapterNameFailsTheClaimWithTheReason(t *testing.T) {
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) {
		t.Error("a device was opened on a held adapter")
		return nil, errors.New("held")
	})
	k := startAdapterKeeper(&desktopAdapterGate, func() (keptAdapter, error) { return nil, errAdapterHeld })
	<-k.done
	desktopKeeper.Store(k)
	t.Cleanup(func() { desktopKeeper.Store(nil); k.close() })

	x := &CoreController{}
	if err := openAdapterTunnel(x); !errors.Is(err, errAdapterHeld) {
		t.Fatalf("err = %v; want the held reason", err)
	}
	requireAdapterFree(t)
}

// A device or a stack that does not come up gives the adapter back.
func TestTunnel_AFailedOpenGivesTheAdapterBack(t *testing.T) {
	for name, open := range map[string]func(tun.Options) (tun.Tun, error){
		"device": func(tun.Options) (tun.Tun, error) { return nil, errors.New("no device") },
		"stack":  func(tun.Options) (tun.Tun, error) { return bareTun{}, nil },
	} {
		t.Run(name, func(t *testing.T) {
			replaceTunDevice(t, open)
			x := &CoreController{}
			if err := openAdapterTunnel(x); err == nil {
				t.Fatal("the tunnel opened")
			}
			x.closeTunnel()
			requireAdapterFree(t)
			x.closeTunnel() // a second one has nothing to close
		})
	}
}

// bareTun is a device gVisor has no endpoint for.
type bareTun struct{ tun.Tun }

func (bareTun) Close() error { return nil }

func requireAdapterFree(t *testing.T) {
	t.Helper()
	release, err := desktopAdapterGate.claim(time.Second)
	if err != nil {
		t.Fatalf("the adapter's gate stayed held: %v", err)
	}
	release()
}
