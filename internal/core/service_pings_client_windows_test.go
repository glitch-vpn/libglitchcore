//go:build windows && !service

package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func measuredHere(t *testing.T) *bool {
	t.Helper()
	here := new(bool)
	pastTunnel(t, func(_ context.Context, req pinger.Request, onResult func(pinger.Result)) {
		*here = true
		for i := range req.Links {
			onResult(pinger.Result{Index: i, Error: "here"})
		}
	})
	return here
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

func TestALongListIsAskedOfTheServiceInParts(t *testing.T) {
	measuredHere(t)
	var parts []int
	standInForFetchPasses(t, 7, 7, func(command string, pipe net.Conn) {
		var asked struct{ Payload pinger.Request }
		if err := json.Unmarshal([]byte(command), &asked); err != nil {
			t.Error(err)
		}
		parts = append(parts, len(asked.Payload.Links))
		_, _ = io.WriteString(pipe, `{"ok":true}`+"\n")
		for i, link := range asked.Payload.Links {
			_ = json.NewEncoder(pipe).Encode(pinger.Result{Index: i, Error: link})
		}
	})
	links := make([]string, servicePingLinks+500)
	for i := range links {
		links[i] = fmt.Sprintf("server-%d", i)
	}
	if got := resultErrors(measurePings(context.Background(), pinger.Request{Links: links}, nil)); !slices.Equal(got, links) {
		t.Error("a result is not its link's")
	}
	if !slices.Equal(parts, []int{servicePingLinks, 500}) {
		t.Errorf("asked in parts of %d", parts)
	}
	big := strings.Repeat("x", servicePingBytes)
	if got := servicePingPart([]string{big, "a"}); got != 1 {
		t.Errorf("a part of %d with a link as long as a part", got)
	}
}

func TestTheServiceIsNotGivenTheKeyOfAProxySessionHere(t *testing.T) {
	measuredHere(t)
	previous := tunnelKeysOf
	t.Cleanup(func() { tunnelKeysOf = previous })
	tunnelKeysOf = func(link string) []string { return map[string][]string{"wg": {"k p"}}[link] }
	ctl := &CoreController{}
	ctl.current.Store(&engineSession{x: ctl, links: []string{"wg"}})
	replaceController(t, ctl)
	standInForFetchPasses(t, 7, 7, func(command string, pipe net.Conn) {
		if strings.Contains(command, "wg") {
			t.Errorf("sent %s", command)
		}
		_, _ = io.WriteString(pipe, `{"ok":true}`+"\n"+`{"index":0,"error":"unsupported"}`+"\n"+`{"index":1,"alive":true,"delayMs":5}`+"\n")
	})
	got := resultErrors(measurePings(context.Background(), pinger.Request{Links: []string{"wg", "a"}}, nil))
	if !slices.Equal(got, []string{notMeasured, "5"}) {
		t.Errorf("got %q", got)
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
