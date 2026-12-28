//go:build service && windows

package core

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const (
	// maxServiceLinkRelays leaves a caller half of maxCommandConnectionsPerCaller:
	// a relay holds its pipe, and Connect needs one too.
	maxServiceLinkRelays       = maxCommandConnectionsPerCaller / 2
	serviceLinkRelayIdleSec    = 60
	serviceLinkRelayWriteLimit = time.Second

	tooManyLinkRelaysReply = "too many relays open"
)

// serviceLinkRelay is a relay the service opens past its own traffic block for a
// program that asked. It ends with its command pipe, which only shows whose the
// program is: any of the served user's may ask, through a link of its own.
type serviceLinkRelay struct {
	req   linkrelay.Request
	start context.Context // untilNextStart as it was when the relay was admitted
	leave func()          // of tunnelPings, which a start waits for
}

// serviceLinkRelays holds a token for each relay there is.
var serviceLinkRelays = make(chan struct{}, maxServiceLinkRelays)

// admitLinkRelay checks and registers a relay; serve opens it, once no lock is
// held. A session refuses it, a dead one too: its server answers only the last to
// greet it with one pair of keys.
func admitLinkRelay(ctl *CoreController, payload json.RawMessage) pipeResponse {
	var req linkrelay.Request
	if json.Unmarshal(payload, &req) != nil {
		return pipeResponse{OK: false, Error: string(owntraffic.InvalidPolicy)}
	}
	req.IdleSec = min(req.IdleSec, serviceLinkRelayIdleSec)
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	// Both before the check: a start that comes in during it ends the relay and
	// waits for it.
	relay := &serviceLinkRelay{req: req, start: untilNextStart.Load(), leave: tunnelPings.enter()}
	if !mayFetchPastBlockLocked(ctl) || ctl.current.Load() != nil {
		relay.leave()
		return pipeResponse{OK: false, Error: string(owntraffic.NoEligibleRoute)}
	}
	select {
	case serviceLinkRelays <- struct{}{}:
	default:
		relay.leave()
		return pipeResponse{OK: false, Error: tooManyLinkRelaysReply}
	}
	return pipeResponse{OK: true, linkRelay: relay}
}

func (r *serviceLinkRelay) release() {
	r.leave()
	<-serviceLinkRelays
}

// serve ends with the client's pipe or a byte the client writes, who can then
// read on until the pipe closes: the link is released by then. The answer to a
// link that did not open has no word of the engine's, which could quote it.
func (r *serviceLinkRelay) serve(service context.Context, client net.Conn, answer func(pipeResponse) bool) {
	defer r.release()
	ctx, end := context.WithCancel(service)
	defer end()
	defer context.AfterFunc(r.start, end)()
	go func() {
		_, _ = client.Read(make([]byte, 1))
		end()
	}()
	reply := func(response pipeResponse) bool {
		_ = client.SetWriteDeadline(time.Now().Add(serviceLinkRelayWriteLimit)) // it may not be reading
		return answer(response)
	}
	if pinger.SendsInTheClear(r.req.Link) {
		// The network would read the host of each download, which nobody was asked about.
		reply(pipeResponse{OK: false, Error: string(owntraffic.Unsupported)})
		return
	}
	info, err := linkrelay.Open(ctx, r.req, wayOutside)
	switch {
	case ctx.Err() != nil:
		reply(pipeResponse{OK: false, Error: string(owntraffic.NoEligibleRoute)})
	case errors.Is(err, pinger.ErrECHLookup):
		// A DNS server of the link's choice would hear from this machine.
		reply(pipeResponse{OK: false, Error: string(owntraffic.Unsupported)})
	case err != nil:
		reply(pipeResponse{OK: false, Error: string(owntraffic.Unavailable)})
	default:
		log.Printf("[relay] a link's connections are let past the block")
		if !reply(pipeResponse{OK: true, Data: info}) {
			end()
		}
	}
	linkrelay.Wait(info.ID)
}
