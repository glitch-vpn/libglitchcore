//go:build service && windows

package core

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const (
	servicePingConcurrency = 64
	servicePingTimeoutMs   = 30_000
)

// servicePingWriteLimit bounds a client that stopped reading. A test shortens it.
var servicePingWriteLimit = 5 * time.Second

var servicePingSlots = make(chan struct{}, servicePingRuns)

// servicePings are pings the service measures for the app, whose own sockets the
// kill switch and the tunnel's strict route hold. The caller gets times and
// verdicts, never a connection.
type servicePings struct{ req pinger.Request }

func admitPings(payload json.RawMessage) pipeResponse {
	var asked pinger.Request
	if json.Unmarshal(payload, &asked) != nil || len(asked.Links) == 0 || len(asked.Links) > servicePingLinks {
		return pipeResponse{OK: false, Error: string(owntraffic.InvalidPolicy)}
	}
	select {
	case servicePingSlots <- struct{}{}:
	default:
		return pipeResponse{OK: false, Error: string(owntraffic.Unavailable)}
	}
	req := servicePingRequest(asked, asked.Links)
	req.TimeoutMs = min(req.TimeoutMs, servicePingTimeoutMs)
	req.Concurrency = min(pinger.Concurrency(req.Concurrency, len(req.Links)), servicePingConcurrency)
	log.Printf("[ping] measuring %d servers", len(req.Links))
	return pipeResponse{OK: true, pass: &servicePings{req}}
}

func (p *servicePings) release() { <-servicePingSlots }

// serve ends with the client's pipe, which is how the client stops a run.
func (p *servicePings) serve(service context.Context, client net.Conn, answer func(pipeResponse)) {
	defer p.release()
	ctx, end := context.WithCancel(service)
	defer end()
	go func() {
		_, _ = io.Copy(io.Discard, client)
		end()
	}()
	answer(pipeResponse{OK: true})
	var writing sync.Mutex
	lines := json.NewEncoder(client)
	measurePingsHere(ctx, p.req, func(result pinger.Result) {
		writing.Lock()
		defer writing.Unlock()
		_ = client.SetWriteDeadline(time.Now().Add(servicePingWriteLimit))
		if ctx.Err() == nil && lines.Encode(result) != nil {
			end()
		}
	})
}
