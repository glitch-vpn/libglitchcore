//go:build windows && !service

package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"syscall"
	"testing"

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
	blockHoldsThisProcess = func() bool { return by }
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

func TestAStoppedRunLeavesTheService(t *testing.T) {
	measuredHere(t)
	ctx, stop := context.WithCancel(context.Background())
	left := make(chan struct{})
	standInForFetchPasses(t, 7, 7, func(_ string, pipe net.Conn) {
		_, _ = io.WriteString(pipe, `{"ok":true}`+"\n")
		stop()
		_, _ = io.Copy(io.Discard, pipe)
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
		_, _ = io.Copy(io.Discard, pipe)
	})
	if got := resultErrors(measurePings(context.Background(), pinger.Request{Links: []string{"a"}}, nil)); !slices.Equal(got, []string{notMeasured}) {
		t.Errorf("got %q", got)
	}
}

func TestABlockIsKnownByTheRefusalOfASocket(t *testing.T) {
	previous := farDialer
	t.Cleanup(func() { farDialer = previous })
	for _, c := range []struct {
		ipv4, ipv6 error
		held       bool
	}{
		{windows.WSAEACCES, windows.WSAENETUNREACH, true},
		{windows.WSAENETUNREACH, windows.WSAEACCES, true},
		{windows.WSAENETUNREACH, windows.WSAENETUNREACH, false},
	} {
		farDialer.Control = func(network, _ string, _ syscall.RawConn) error {
			if network == "udp4" {
				return os.NewSyscallError("connect", c.ipv4)
			}
			return os.NewSyscallError("connect", c.ipv6)
		}
		if blockHoldsThisProcess() != c.held {
			t.Errorf("%v, %v: held %v", c.ipv4, c.ipv6, !c.held)
		}
	}
}
