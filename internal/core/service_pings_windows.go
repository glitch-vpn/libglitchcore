//go:build service && windows

package core

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

// servicePings are pings the service measures for the app, whose own sockets the
// kill switch and the tunnel hold. The caller gets a time or a verdict in the
// service's own words, and nothing a server wrote.
type servicePings struct {
	req   pinger.Request
	start context.Context // untilNextStart as it was when the run was admitted
}

// servicePingRuns holds a token for each run under way; the next one waits.
var servicePingRuns = make(chan struct{}, 2)

func admitPings(payload json.RawMessage) pipeResponse {
	var req pinger.Request
	if json.Unmarshal(payload, &req) != nil || len(req.ProbeURL) > 2048 {
		return pipeResponse{OK: false, Error: string(owntraffic.InvalidPolicy)}
	}
	req.OwnTraffic, req.Concurrency = nil, 0 // the service sees to its own memory
	req.TimeoutMs = min(req.TimeoutMs, 10_000)
	return pipeResponse{OK: true, pings: &servicePings{req, untilNextStart.Load()}}
}

// serve ends with the client's pipe, which is how the client stops a run.
func (p *servicePings) serve(service context.Context, client net.Conn, answer func(pipeResponse) bool) {
	ctx, end := context.WithCancel(service)
	defer end()
	defer context.AfterFunc(p.start, func() { _ = client.Close() })()
	go func() {
		_, _ = io.Copy(io.Discard, client)
		end()
	}()
	select {
	case servicePingRuns <- struct{}{}:
		defer func() { <-servicePingRuns }()
	case <-ctx.Done():
		return
	}
	answer(pipeResponse{OK: true})
	log.Printf("[ping] measuring %d servers", len(p.req.Links))
	measurePingsHere(ctx, p.req, func(result pinger.Result) {
		if ctx.Err() != nil {
			return // the end of the run, not the server's
		}
		if !result.Alive && result.Error != pinger.ErrNotMeasured.Error() {
			result.Error = "unreachable"
		}
		_ = json.NewEncoder(client).Encode(result) // one write, whole beside the others
	})
}
