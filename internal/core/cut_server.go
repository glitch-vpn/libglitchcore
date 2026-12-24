package core

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

const (
	// carriedFlowBytes is what one flow receives only from a server that carries
	// whole connections.
	carriedFlowBytes = 64 << 10
	// cutCheckRequests go over one connection, in more packets than a cut one
	// passes.
	cutCheckRequests = 32
	// cutMaxDoublings bounds the bytes a suspicion takes at 1 MiB.
	cutMaxDoublings = 4
)

var (
	// cutSuspicionWait is how long small flows have to go on before they are
	// suspected: a page brings its one large flow within it.
	cutSuspicionWait = 10 * time.Second
	// cutRechecks are the waits between the checks of a server called cut; the
	// last one repeats.
	cutRechecks = [...]time.Duration{30 * time.Second, 60 * time.Second, 2 * time.Minute, 5 * time.Minute}

	errSecondDial = errors.New("the check keeps to one connection")
)

// serverCut is whether the session's server carries only the first packets of
// each connection. Every new flow is answered then, so the link reads up while
// pages stop half loaded.
type serverCut struct {
	// epoch moves with all that ends a suspicion or a verdict: a flow the
	// server carried on, another network, another server.
	epoch atomic.Uint64
	// said is one more than the epoch the server was called cut in.
	said      atomic.Uint64
	doublings atomic.Uint32
}

func (c *serverCut) stands() bool { return c.said.Load() == c.epoch.Load()+1 }

// startOver forgets what was found out about another server or network.
func (c *serverCut) startOver() {
	c.doublings.Store(0)
	c.epoch.Add(1)
}

func (c *serverCut) takeOver(from *serverCut) {
	c.doublings.Store(from.doublings.Load())
	if from.stands() {
		c.said.Store(c.epoch.Load() + 1)
	}
}

func (c *serverCut) suspicionBytes() uint64 {
	return carriedFlowBytes << min(c.doublings.Load(), cutMaxDoublings)
}

// flowReceipt is what one flow of the main exit received.
type flowReceipt struct{ bytes atomic.Uint64 }

func (r *flowReceipt) add(n uint64, cut *serverCut) {
	if cut == nil {
		return
	}
	if total := r.bytes.Add(n); total/carriedFlowBytes != (total-n)/carriedFlowBytes {
		cut.epoch.Add(1)
	}
}

// followServerCut suspects the server when much has come in and no flow of it
// was large, and then asks. looks brings the bytes the main exit's flows have
// received, while the link reads up.
func (s *engineSession) followServerCut(ctx context.Context, p livenessParams, looks <-chan uint64) {
	cut := &s.cut
	epoch, counted := cut.epoch.Load(), uint64(0)
	var since time.Time
	called, rechecks := cut.stands(), 0
	recheck := time.NewTimer(cutRechecks[0])
	defer recheck.Stop()
	if !called {
		recheck.Stop()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-recheck.C:
			if !cut.stands() {
				continue
			}
			if p.askOverOneConnection(ctx, cut) == serverCarries {
				cut.doublings.Add(1)
				cut.epoch.Add(1)
				continue
			}
			rechecks = min(rechecks+1, len(cutRechecks)-1)
			recheck.Reset(cutRechecks[rechecks])
		case received := <-looks:
			if now := cut.epoch.Load(); now != epoch {
				epoch, counted, since = now, received, time.Time{}
				if called {
					called = false
					recheck.Stop()
					log.Printf("[liveness] %s: the server is no longer taken for one that cuts connections", p.engine)
				}
			}
			if called || s.exitPerConnection.Load() {
				continue
			}
			if since.IsZero() && received != counted {
				since = time.Now()
			}
			if received-counted < cut.suspicionBytes() || time.Since(since) < cutSuspicionWait {
				continue
			}
			counted, since = received, time.Time{}
			// One silence can be a hole in a mobile network.
			answer := p.askOverOneConnection(ctx, cut)
			if answer == serverFellSilent {
				answer = p.askOverOneConnection(ctx, cut)
			}
			if cut.epoch.Load() != epoch || ctx.Err() != nil {
				continue
			}
			if answer != serverFellSilent {
				cut.doublings.Add(1)
				continue
			}
			cut.said.Store(epoch + 1)
			called, rechecks = true, 0
			recheck.Reset(cutRechecks[0])
			logfmt.Warnf("[liveness] %s: the server carries only the first packets of a connection", p.engine)
		}
	}
}

type serverAnswer int

const (
	serverSaysNothing serverAnswer = iota
	serverCarries
	serverFellSilent
)

// askOverOneConnection asks for the probe's page again and again over one
// connection. Only silence after an answer, while a new connection is answered,
// speaks of a cut: a connection that closes can be the page's own limit. It
// stops where the user's own flows have settled the question.
func (p livenessParams) askOverOneConnection(ctx context.Context, cut *serverCut) serverAnswer {
	epoch := cut.epoch.Load()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var dialed atomic.Bool
	transport := &http.Transport{DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
		if dialed.Swap(true) {
			return nil, errSecondDial
		}
		// An engine ends the flow with the context of its dial, which has to
		// outlast the first request's.
		return p.dial(ctx, network, addr)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	for answered := range cutCheckRequests {
		if cut.epoch.Load() != epoch {
			return serverSaysNothing
		}
		silent, err := askWithin(ctx, client, p.probeURL, p.timings.probeTimeout)
		if err == nil {
			continue
		}
		if !silent || answered == 0 {
			return serverSaysNothing
		}
		attempt, cancelAttempt := context.WithTimeout(ctx, p.timings.probeTimeout)
		defer cancelAttempt()
		if _, err := p.probe(attempt); err != nil {
			return serverSaysNothing
		}
		return serverFellSilent
	}
	return serverCarries
}

func askWithin(ctx context.Context, client *http.Client, url string, limit time.Duration) (silent bool, err error) {
	attempt, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	request, err := http.NewRequestWithContext(attempt, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	response, err := client.Do(request)
	if err == nil {
		_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
	}
	return errors.Is(attempt.Err(), context.DeadlineExceeded), err
}
