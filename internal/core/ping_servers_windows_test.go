//go:build windows && !service

package core

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func measuredHere(t *testing.T) *bool {
	t.Helper()
	here := new(bool)
	measuredBy(t, func(_ context.Context, req pinger.Request, onResult func(pinger.Result)) {
		*here = true
		for i := range req.Links {
			onResult(pinger.Result{Index: i, Error: "here"})
		}
	})
	return here
}

func blocked(t *testing.T, by bool) {
	t.Helper()
	previous := blockHoldsThisProcess
	t.Cleanup(func() { blockHoldsThisProcess = previous })
	blockHoldsThisProcess = func(context.Context) bool { return by }
}

func resultErrors(results []pinger.Result) []string {
	texts := make([]string, len(results))
	for _, result := range results {
		texts[result.Index] = result.Error
		if result.Alive {
			texts[result.Index] = fmt.Sprint(result.DelayMs)
		}
	}
	return texts
}

func TestPingsAreTheServicesWhereItIsThere(t *testing.T) {
	two := pinger.Request{Links: []string{"a", "b"}}
	for name, c := range map[string]struct {
		running uint32
		answer  string
		here    bool
		want    []string
	}{
		"every result":     {7, `{"ok":true}` + "\n" + `{"index":1,"alive":true,"delayMs":40}` + "\n" + `{"index":0,"error":"dead"}`, false, []string{"dead", "40"}},
		"cut short":        {7, `{"ok":true}` + "\n" + `{"index":1,"alive":true,"delayMs":40}`, false, []string{notMeasured, "40"}},
		"refused":          {7, `{"ok":false,"error":"unavailable"}`, false, []string{notMeasured, notMeasured}},
		"no answer":        {7, "", false, []string{notMeasured, notMeasured}},
		"a stray index":    {7, `{"ok":true}` + "\n" + `{"index":9,"alive":true}` + "\n" + `{"index":0,"alive":true,"delayMs":3}`, false, []string{"3", notMeasured}},
		"an older service": {7, `{"ok":false,"error":"unknown action: measure_pings"}`, true, []string{"here", "here"}},
		"no service":       {0, "", true, []string{"here", "here"}},
	} {
		t.Run(name, func(t *testing.T) {
			here := measuredHere(t)
			blocked(t, !c.here)
			standInForFetchPasses(t, c.running, c.running, func(_ string, pipe net.Conn) { _, _ = io.WriteString(pipe, c.answer+"\n") })
			var streamed []pinger.Result
			results := measurePings(context.Background(), two, func(result pinger.Result) { streamed = append(streamed, result) })
			if got := resultErrors(results); !slices.Equal(got, c.want) || *here != c.here {
				t.Errorf("got %q, measured here %v", got, *here)
			}
			if got := resultErrors(streamed); len(streamed) != 2 || !slices.Equal(got, c.want) {
				t.Errorf("streamed %+v", streamed)
			}
			if results[0].Index != 0 || results[1].Index != 1 {
				t.Errorf("not in the order of the links: %+v", results)
			}
		})
	}
}

func TestTheServiceHearsWhetherAPingChecksForACut(t *testing.T) {
	for _, asked := range []bool{true, false} {
		blocked(t, true)
		var command string
		standInForFetchPasses(t, 7, 7, func(line string, pipe net.Conn) {
			command = line
			_, _ = io.WriteString(pipe, `{"ok":true}`+"\n"+`{"index":0,"alive":true}`+"\n")
		})
		measurePings(context.Background(), pinger.Request{Links: []string{"a"}, CheckCut: asked}, nil)
		if strings.Contains(command, `"checkCut":true`) != asked {
			t.Errorf("asked %v: %s", asked, command)
		}
	}
}

func TestABlockWhoseServiceIsNotThereCallsNoServerDead(t *testing.T) {
	here := measuredHere(t)
	blocked(t, true)
	standInForFetchPasses(t, 0, 0, nil)
	got := resultErrors(measurePings(context.Background(), pinger.Request{Links: []string{"a", "b"}}, nil))
	if *here || !slices.Equal(got, []string{notMeasured, notMeasured}) {
		t.Errorf("got %q, measured here %v", got, *here)
	}
}

func TestPingsBesideASessionOfThisProcessAreItsOwn(t *testing.T) {
	here := measuredHere(t)
	blocked(t, false)
	ctl := &CoreController{}
	ctl.starts.begin(engineStart{engine: "xray"})
	replaceController(t, ctl)
	standInForFetchPasses(t, 7, 7, func(command string, _ net.Conn) { t.Errorf("sent %s", command) })
	measurePings(context.Background(), pinger.Request{Links: []string{"a"}}, nil)
	if !*here {
		t.Error("not measured here")
	}
}

// A pipe holds 64 KB: the command of a long list waits for the service to read.
func TestACommandWaitsForAServiceThatReadsLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer endPings() // no context of the bubble outlives it
		here := measuredHere(t)
		standInForFetchPasses(t, 7, 7, nil)
		dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
			service, client := net.Pipe()
			go func() {
				defer service.Close()
				time.Sleep(2 * tunnelPingsWait)
				if command, err := bufio.NewReader(service).ReadString('\n'); err == nil && strings.Contains(command, "measure_pings") {
					_, _ = io.WriteString(service, `{"ok":true}`+"\n"+`{"index":0,"alive":true,"delayMs":3}`+"\n")
				}
			}()
			return client, 7, nil
		}
		if got := resultErrors(measurePings(t.Context(), pinger.Request{Links: []string{"a"}}, nil)); *here || !slices.Equal(got, []string{"3"}) {
			t.Errorf("got %q, measured here %v", got, *here)
		}
	})
}

func TestARunEndsBeforeTheServiceReadsItsCommand(t *testing.T) {
	measuredHere(t)
	standInForFetchPasses(t, 7, 7, nil)
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		service, client := net.Pipe()
		t.Cleanup(func() { _ = service.Close() })
		return client, 7, nil
	}
	ctx, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	begun := time.Now()
	measurePings(ctx, pinger.Request{Links: []string{"a"}}, nil)
	if took := time.Since(begun); took > tunnelPingsWait+time.Second {
		t.Errorf("it took %v", took)
	}
}

// The start is over before the question to Windows is: nothing counts it then.
func TestAStartEndsARunThatAsksAboutTheBlock(t *testing.T) {
	here := measuredHere(t)
	blocked(t, false)
	blockHoldsThisProcess = func(context.Context) bool {
		if err := startAfterPings(func() error { return nil }); err != nil {
			t.Error(err)
		}
		return false
	}
	standInForFetchPasses(t, 0, 0, nil)
	got := resultErrors(measurePings(context.Background(), pinger.Request{Links: []string{"a"}}, nil))
	if *here || !slices.Equal(got, []string{notMeasured}) {
		t.Errorf("got %q, measured here %v", got, *here)
	}
}

func TestAStoppedRunLeavesTheService(t *testing.T) {
	measuredHere(t)
	ctx, stop := context.WithCancel(context.Background())
	left := make(chan struct{})
	standInForFetchPasses(t, 7, 7, func(_ string, pipe net.Conn) {
		_, _ = io.WriteString(pipe, `{"ok":true}`+"\n")
		stop()
		_, _ = pipe.Read(make([]byte, 1))
		close(left)
	})
	if results := measurePings(ctx, pinger.Request{Links: []string{"a"}}, nil); len(results) != 0 {
		t.Errorf("got %+v", results)
	}
	<-left
}

func TestAStartHereEndsTheServicesRun(t *testing.T) {
	measuredHere(t)
	standInForFetchPasses(t, 7, 7, func(_ string, pipe net.Conn) {
		_, _ = io.WriteString(pipe, `{"ok":true}`+"\n")
		endPings()
		_, _ = pipe.Read(make([]byte, 1))
	})
	if got := resultErrors(measurePings(context.Background(), pinger.Request{Links: []string{"a"}}, nil)); !slices.Equal(got, []string{notMeasured}) {
		t.Errorf("got %q", got)
	}
}

// The service closes the pipe once nothing its pings opened is left.
func TestASessionHereWaitsForTheServicesPings(t *testing.T) {
	measuredHere(t)
	begun, closed := make(chan struct{}), make(chan struct{})
	standInForFetchPasses(t, 7, 7, func(_ string, pipe net.Conn) {
		_, _ = io.WriteString(pipe, `{"ok":true}`+"\n")
		close(begun)
		_, _ = pipe.Read(make([]byte, 1))
		time.Sleep(100 * time.Millisecond)
		close(closed)
	})
	measured := make(chan struct{})
	go func() {
		defer close(measured)
		measurePings(context.Background(), pinger.Request{Links: []string{"a"}}, nil)
	}()
	<-begun
	endPings()
	awaitTunnelPings()
	select {
	case <-closed:
	default:
		t.Error("the session began beside a ping of the service's")
	}
	<-measured
}

// The refusals are simulated. TestWFPABlockIsKnownByItsRefusal has Windows
// itself refuse, by a filter for the two addresses; a machine under the whole
// block with its service stopped is walked by hand.
func TestABlockIsKnownByTheRefusalOfAConnection(t *testing.T) {
	previous := dialFar
	t.Cleanup(func() { dialFar = previous })
	silent, connected := errors.New("silent"), error(nil)
	refused, noRoute, noFamily := error(windows.WSAEACCES), error(windows.WSAENETUNREACH), error(windows.WSAEAFNOSUPPORT)
	for name, c := range map[string]struct {
		ipv4, ipv6 error
		held       bool
	}{
		"a block":                       {refused, refused, true},
		"a block, IPv4 only":            {refused, noRoute, true},
		"a block, IPv6 off":             {refused, noFamily, true},
		"a block, IPv6 only":            {noRoute, refused, true},
		"no block":                      {silent, silent, false},
		"no block, IPv4 only":           {silent, noRoute, false},
		"no block, IPv6 only":           {noRoute, silent, false},
		"a tunnel that takes any":       {connected, noRoute, false},
		"a firewall that closes IPv6":   {silent, refused, false},
		"a firewall that closes IPv4":   {refused, connected, false},
		"a machine without any network": {noRoute, noRoute, false},
	} {
		t.Run(name, func(t *testing.T) {
			dialFar = func(ctx context.Context, network, address string) (net.Conn, error) {
				if network != "tcp" {
					t.Errorf("asked over %s", network)
				}
				err := c.ipv4
				if address == "[2001:db8::1]:443" {
					err = c.ipv6
				}
				switch err {
				case connected:
					here, there := net.Pipe()
					_ = there.Close()
					return here, nil
				case silent:
					<-ctx.Done()
					err = ctx.Err()
				default:
					err = os.NewSyscallError("connectex", err)
				}
				return nil, &net.OpError{Op: "dial", Net: network, Err: err}
			}
			if held := blockHoldsThisProcess(context.Background()); held != c.held {
				t.Errorf("held %v", held)
			}
		})
	}
}
