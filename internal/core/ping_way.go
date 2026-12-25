package core

import (
	"context"
	"slices"
	"sync"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

// tunnelKeysOf are the pairs of keys a link opens a tunnel with, as the engines
// that carry such links read them.
var tunnelKeysOf = func(link string) []string { return nil }

func registerTunnelKeys(read func(link string) []string) {
	others := tunnelKeysOf
	tunnelKeysOf = func(link string) []string { return append(others(link), read(link)...) }
}

// sessionUsesKeysOf: this process's session holds a tunnel with keys of link, or
// one that is starting may. A second greeting with them would have the server
// answer the ping instead.
func sessionUsesKeysOf(link string) bool {
	ctl := globalController.Load()
	if ctl == nil {
		return false
	}
	keys := tunnelKeysOf(link)
	if len(keys) == 0 {
		return false
	}
	if ctl.starts.any(func(engineStart) bool { return true }) {
		return true // its links are not known here
	}
	session := ctl.current.Load()
	if session == nil {
		return false
	}
	return slices.ContainsFunc(slices.Concat(session.links, session.opts.routing.DialedLinks()), func(own string) bool {
		return slices.ContainsFunc(tunnelKeysOf(own), func(key string) bool { return slices.Contains(keys, key) })
	})
}

// pingsPastTunnel are the runs whose sockets go past the tunnel. What ends a
// fetch pass ends them too.
var pingsPastTunnel = struct {
	sync.Mutex
	next int
	end  map[int]context.CancelCauseFunc
}{end: map[int]context.CancelCauseFunc{}}

func endPingsPastTunnel() {
	pingsPastTunnel.Lock()
	defer pingsPastTunnel.Unlock()
	for _, end := range pingsPastTunnel.end {
		end(pinger.ErrNotMeasured)
	}
}

// measurePingsHere measures from this process. A run that a change of the
// session ends reports the links it did not get to as not measured.
func measurePingsHere(caller context.Context, req pinger.Request, onResult func(pinger.Result)) []pinger.Result {
	req.Way = pingWay()
	if req.Way == nil {
		req.ThroughTunnel = tunnelStands
		return measurePingLinks(caller, req, nil, onResult)
	}
	ctx, end := context.WithCancelCause(caller)
	defer end(nil)
	pingsPastTunnel.Lock()
	pingsPastTunnel.next++
	id := pingsPastTunnel.next
	pingsPastTunnel.end[id] = end
	pingsPastTunnel.Unlock()
	defer func() {
		pingsPastTunnel.Lock()
		delete(pingsPastTunnel.end, id)
		pingsPastTunnel.Unlock()
	}()
	results := measurePingLinks(ctx, req, nil, onResult)
	return withNotMeasured(caller, results, len(req.Links), onResult)
}

// withNotMeasured is a result for each of links, in their order. It adds none to
// a run the caller itself ended.
func withNotMeasured(caller context.Context, results []pinger.Result, links int, onResult func(pinger.Result)) []pinger.Result {
	inOrder := func() []pinger.Result {
		slices.SortFunc(results, func(a, b pinger.Result) int { return a.Index - b.Index })
		return results
	}
	if caller.Err() != nil || len(results) == links {
		return inOrder()
	}
	measured := make([]bool, links)
	for _, result := range results {
		measured[result.Index] = true
	}
	for i := range links {
		if measured[i] {
			continue
		}
		result := pinger.Result{Index: i, Error: pinger.ErrNotMeasured.Error()}
		results = append(results, result)
		if onResult != nil {
			onResult(result)
		}
	}
	return inOrder()
}
