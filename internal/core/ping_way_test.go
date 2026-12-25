package core

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

const notMeasured = "not_measured"

// pastTunnel has pings go past the tunnel, on any platform, and measured by
// measure in place of the engines.
func pastTunnel(t *testing.T, measure func(ctx context.Context, req pinger.Request, onResult func(pinger.Result))) {
	t.Helper()
	original, way := measurePingLinks, pingWay
	t.Cleanup(func() { measurePingLinks, pingWay = original, way })
	pingWay = func() *pinger.Way { return &pinger.Way{} }
	measurePingLinks = func(ctx context.Context, req pinger.Request, _ func(context.Context, string, string) (*pinger.Dialer, error), onResult func(pinger.Result)) []pinger.Result {
		var results []pinger.Result
		measure(ctx, req, func(result pinger.Result) {
			results = append(results, result)
			if onResult != nil {
				onResult(result)
			}
		})
		return results
	}
}

func TestAStartEndsAPingAndLeavesNoServerDead(t *testing.T) {
	pastTunnel(t, func(ctx context.Context, _ pinger.Request, onResult func(pinger.Result)) {
		onResult(pinger.Result{Index: 1, Alive: true, DelayMs: 40})
		endWorkPastTunnel()
		<-ctx.Done()
	})
	results := measurePingsHere(context.Background(), pinger.Request{Links: []string{"a", "b", "c"}}, nil)
	want := []pinger.Result{{Index: 0, Error: notMeasured}, {Index: 1, Alive: true, DelayMs: 40}, {Index: 2, Error: notMeasured}}
	if !slices.Equal(results, want) {
		t.Errorf("got %+v", results)
	}
	if len(pingsPastTunnel.end) != 0 {
		t.Error("the run is still registered")
	}
}

func TestARunTheCallerStopsSaysNothingOfTheRest(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	pastTunnel(t, func(context.Context, pinger.Request, func(pinger.Result)) { stop() })
	if results := measurePingsHere(ctx, pinger.Request{Links: []string{"a"}}, nil); len(results) != 0 {
		t.Errorf("got %+v", results)
	}
}

func TestTheSessionsKeyIsNotGreetedWithTwice(t *testing.T) {
	previous := tunnelKeysOf
	t.Cleanup(func() { tunnelKeysOf = previous })
	tunnelKeysOf = func(link string) []string {
		return map[string][]string{"wg": {"k p"}, "wg renamed": {"k p"}, "wg other server": {"k q"}, "wg target": {"t p"}}[link]
	}
	inUse := func(ctl *CoreController) (links []string) {
		replaceController(t, ctl)
		for _, link := range []string{"wg", "wg renamed", "wg other server", "wg target", "vless"} {
			if sessionUsesKeysOf(link) {
				links = append(links, link)
			}
		}
		return links
	}
	if got := inUse(&CoreController{}); got != nil {
		t.Errorf("with no session: %q", got)
	}
	connected := &CoreController{}
	session := &engineSession{x: connected, links: []string{"vless", "wg"}}
	session.opts.routing = routing.Profile{
		Targets: &routing.Targets{Servers: []routing.TargetServer{{ID: "home", Link: "wg target"}}},
		Tiers:   []routing.Tier{{Routes: []routing.Route{{To: "home"}}}},
	}
	connected.current.Store(session)
	if got := inUse(connected); !slices.Equal(got, []string{"wg", "wg renamed", "wg target"}) {
		t.Errorf("connected: %q", got)
	}
	starting := &CoreController{}
	starting.starts.begin(engineStart{})
	if got := inUse(starting); len(got) != 4 {
		t.Errorf("while a session starts: %q", got)
	}
}

func TestAPingAsksTheServiceOnlyForWhatItNeeds(t *testing.T) {
	var req pinger.Request
	const asked = `{"links":["a"],"engine":"xray","probeUrl":"https://p.test","timeoutMs":7,"concurrency":3,"fingerprint":"firefox","muxConcurrency":8,"runId":"r"}`
	if err := json.Unmarshal([]byte(asked), &req); err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(servicePingRequest(req, req.Links))
	if err != nil {
		t.Fatal(err)
	}
	var got pinger.Request
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}
	if got.RunID != "" || got.Engine != "xray" || got.ProbeURL != "https://p.test" || got.TimeoutMs != 7 || got.Concurrency != 3 || got.SessionSettings != req.SessionSettings {
		t.Errorf("sent %s", wire)
	}
}
