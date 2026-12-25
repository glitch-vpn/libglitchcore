//go:build with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

const brokenTiers = `[{"direct":["203.0.113.20/32","geosite:good","geosite:text"]}]`

// leftOutSaid collects what each 510 and 511 says of the lists left out, "" for
// one that does not say.
type leftOutSaid struct {
	mu   sync.Mutex
	said []string
}

func (l *leftOutSaid) last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.said) == 0 {
		return ""
	}
	return l.said[len(l.said)-1]
}

func listenForLeftOut(t *testing.T, r *changeRig) *leftOutSaid {
	t.Helper()
	heard := &leftOutSaid{}
	setStatusSink(func(code int32, message string) {
		if code == SessionSwapEvent || code == SessionSnapshotEvent {
			said := "unsaid"
			if lists := leftOutOf(t, message); lists != nil {
				said = "[" + strings.Join(lists, " ") + "]"
			}
			heard.mu.Lock()
			heard.said = append(heard.said, said)
			heard.mu.Unlock()
		}
		r.events.take(code, message)
	})
	return heard
}

// The rules a change cannot read are left out of the new session, a rollback
// names those of the session it brings back, and a change onto readable files
// names none.
func TestSessionChange_SaysWhichGeoListsAreLeftOut(t *testing.T) {
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			broken := brokenGeoFolder(t)
			r := newChangeRig(t, pair[0], pair[1])
			heard := listenForLeftOut(t, r)
			ask := func(engine, server, tiers string) {
				t.Helper()
				request := r.request(server)
				request.Opts["geoAssetsDir"] = broken
				request.Opts["routingTiers"] = tiers
				if result := r.x.engineStart(engine, request); result != glitchCoreResultSuccess {
					t.Fatalf("change = %d", result)
				}
			}
			r.events.forget()
			before := r.events.checkpoint()
			ask(pair[1], "B", brokenTiers)
			r.waitForChange(t, before, pair[1])
			if got := heard.said; !slices.Equal(got, []string{"unsaid", "[geosite:text]"}) {
				t.Errorf("the change says %v", got)
			}
			r.waitForLink(t)
			r.requireCarries(t, "B")
			if got := targetOf(t, r.x.current.Load(), "www.good.example", ""); got != "direct" {
				t.Errorf("a list beside the broken one sends its site %s", got)
			}

			request := r.request("A")
			request.Config = "nonsense://x"
			r.events.forget()
			r.x.engineStart(pair[0], request)
			r.events.waitFor(t, swapFailed, 1)
			if got := heard.last(); got != "[geosite:text]" {
				t.Errorf("the rollback says %s", got)
			}
			r.waitForLink(t)
			r.requireCarries(t, "B")

			r.x.replaySession()
			if got := heard.last(); got != "[geosite:text]" {
				t.Errorf("the replay says %s", got)
			}

			r.change(t, pair[0], "A")
			if got := heard.last(); got != "[]" {
				t.Errorf("a change onto readable files says %s", got)
			}
		})
	}
}

// A change nobody asked for does not cost the running session a rule, nor its
// connections, where as many lists are out of the new one too. A list the client
// says may be out does not hold it up, nor what is broken in a list outside the
// part a rule reads.
func TestSessionChange_ThatMayLackOnlyGivenListsKeepsTheOthers(t *testing.T) {
	for _, pair := range changePairs {
		t.Run(pair[0]+" to "+pair[1], func(t *testing.T) {
			folder := brokenGeoFolder(t)
			r := newChangeRig(t, pair[0], pair[1])
			heard := listenForLeftOut(t, r)
			ask := func(engine, server, tiers string, mayLack ...string) {
				t.Helper()
				request := r.request(server)
				request.Opts["geoAssetsDir"] = folder
				request.Opts["routingTiers"] = tiers
				if mayLack != nil {
					request.Opts[sessionSwapMayLackOption] = strings.Join(mayLack, ",")
				}
				if result := r.x.engineStart(engine, request); result != glitchCoreResultSuccess {
					t.Fatalf("change = %d", result)
				}
			}
			before := r.events.checkpoint()
			ask(pair[0], "A", `[{"direct":["203.0.113.20/32","geosite:good","geosite:text"]}]`)
			r.waitForChange(t, before, pair[0])
			r.waitForLink(t)
			session := r.x.current.Load()
			open, err := r.dial(netip.AddrPortFrom(changeTestProxied, r.nextPort()))
			if err != nil {
				t.Fatal(err)
			}
			defer open.Close()
			if _, _, err := askAnswering(open, "first"); err != nil {
				t.Fatal(err)
			}

			r.events.forget()
			ask(pair[1], "B", `[{"direct":["203.0.113.20/32","geosite:good","geoip:cut"]}]`, "geosite:text")
			r.events.waitFor(t, swapFailed, 1)
			way := pair[0] + ">" + pair[1]
			r.requireEvents(t, "switching "+way, "failed "+way+" "+swapFailedRules)
			if r.x.current.Load() != session || session.over.Load() {
				t.Fatal("the session was exchanged")
			}
			if got := heard.last(); got != "[geosite:text]" {
				t.Errorf("the session that goes on says %s", got)
			}
			if _, _, err := askAnswering(open, "second"); err != nil {
				t.Errorf("the open connection did not go on: %v", err)
			}
			r.requireCarries(t, "A")

			before = r.events.checkpoint()
			ask(pair[1], "B", `[{"direct":["203.0.113.20/32","geosite:mixed@whole","geosite:zero@whole","geosite:text"]}]`, "geosite:text")
			r.waitForChange(t, before, pair[1])
			r.waitForLink(t)
			r.requireCarries(t, "B")
		})
	}
}
