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

// serviceLinkRelay is a relay the service opens past its own traffic block, or
// through its session, for a program that asked. It ends with its command pipe, which only shows whose the
// program is: any of the served user's may ask, through a link of its own.
type serviceLinkRelay struct {
	req   linkrelay.Request
	start context.Context // untilNextStart as it was when the relay was admitted
	leave func()          // of tunnelPings, which a start waits for
	// through is the session's own way to the link's server, nil for a relay past
	// the block.
	through *pinger.Dialer
}

// serviceLinkRelays holds a token for each relay there is.
var serviceLinkRelays = make(chan struct{}, maxServiceLinkRelays)

// admitLinkRelay checks and registers a relay; serve opens it, once no lock is
// held. Beside a session, a dead one too, it takes only the link of a server whose
// tunnel the session has, and goes through that tunnel (admitPing). Any other is the
// caller's to open.
func admitLinkRelay(ctl *CoreController, payload json.RawMessage) pipeResponse {
	var req linkrelay.Request
	if json.Unmarshal(payload, &req) != nil {
		return pipeResponse{OK: false, Error: string(owntraffic.InvalidPolicy)}
	}
	req.IdleSec = min(req.IdleSec, serviceLinkRelayIdleSec)
	// Both before the checks: a start that comes in during them ends the relay and
	// waits for it.
	relay := &serviceLinkRelay{req: req, start: untilNextStart.Load(), leave: tunnelPings.enter()}
	admitted, err := admitPing(context.Background(), req.Link)
	if err != nil {
		// The caller would greet the session's server in its place.
		relay.leave()
		return pipeResponse{OK: false, Error: string(owntraffic.Unavailable)}
	}
	if admitted != nil {
		relay.through = admitted.Through
		admitted.Done()
	}
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	if relay.through == nil && (!mayFetchPastBlockLocked(ctl) || ctl.current.Load() != nil) {
		relay.leave()
		return pipeResponse{OK: false, Error: string(owntraffic.NoEligibleRoute)}
	}
	select {
	case serviceLinkRelays <- struct{}{}:
	default:
		relay.releaseThrough()
		relay.leave()
		return pipeResponse{OK: false, Error: tooManyLinkRelaysReply}
	}
	return pipeResponse{OK: true, linkRelay: relay}
}

// leaveLinkRelay is the answer where a session was not looked for, or a start may be
// what ended the opening: the caller opens the link itself, unless it has keys that a
// session may have too.
func leaveLinkRelay(link string) pipeResponse {
	if len(tunnelKeys(link)) > 0 {
		return pipeResponse{OK: false, Error: string(owntraffic.Unavailable)}
	}
	return pipeResponse{OK: false, Error: string(owntraffic.NoEligibleRoute)}
}

func (r *serviceLinkRelay) releaseThrough() {
	if r.through != nil {
		r.through.Release()
	}
}

func (r *serviceLinkRelay) release() {
	r.releaseThrough()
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
	if r.through == nil && pinger.SendsInTheClear(r.req.Link) {
		// The network would read the host of each download, which nobody was asked about.
		reply(pipeResponse{OK: false, Error: string(owntraffic.Unsupported)})
		return
	}
	var info linkrelay.Info
	var err error
	if through := r.through; through != nil {
		r.through = nil // the relay releases it
		info, err = linkrelay.OpenThrough(ctx, through, r.req)
	} else if info, err = linkrelay.Open(ctx, r.req, wayOutside); err == nil {
		log.Printf("[relay] a link's connections are let past the block")
	}
	switch {
	case ctx.Err() != nil:
		reply(leaveLinkRelay(r.req.Link))
	case errors.Is(err, pinger.ErrECHLookup):
		// A DNS server of the link's choice would hear from this machine.
		reply(pipeResponse{OK: false, Error: string(owntraffic.Unsupported)})
	case err != nil:
		reply(pipeResponse{OK: false, Error: string(owntraffic.Unavailable)})
	default:
		if !reply(pipeResponse{OK: true, Data: info}) {
			end()
		}
	}
	linkrelay.Wait(info.ID)
}
