//go:build !with_tun2socks && (!no_xray || !no_mihomo)

package core

import (
	"context"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// sessionSwapSupported: every session that is no proxy stands on the core's
// tunnel.
const sessionSwapSupported = true

func sameTunnel(current, next engineOpts) bool { return tunnelSpecOf(current) == tunnelSpecOf(next) }

// tunnelRun is an engineRun the core's tunnel feeds.
type tunnelRun interface {
	engineRun
	// begin has the engine take flows. It cannot fail.
	begin(t *tunnel)
	feed() sessionFlows
	watches() sessionWatches
	// leaveServers ends what the session has with its servers, and the engine as
	// far as its direct flows do without it.
	leaveServers()
	// emptied is closed once the session carries nothing.
	emptied() <-chan struct{}
	// sharesPeer: a server tells the two sessions apart by nothing, so both
	// cannot be up at it.
	sharesPeer(next *engineSession) bool
}

// handOver makes next the current session: flows that open from here on are
// its, and the one before it is retired. errChangeOvertaken leaves everything
// as it was. What a client hears of it comes in one piece, with no number of
// either session in between (statsMu). The caller holds coreMutex.
func (x *CoreController) handOver(change *sessionChange, current, next *engineSession) error {
	x.turn.Lock()
	defer x.turn.Unlock()
	if x.change != change || !x.sessionGen.CompareAndSwap(current.mark, current.mark+1) {
		return errChangeOvertaken
	}
	x.change = nil
	next.mark = current.mark + 1
	run, old := next.run.(tunnelRun), current.run.(tunnelRun)
	watches := run.watches()

	x.statsMu.Lock()
	// Before begin, which may wait for a lock a reset of the old one holds.
	current.stopLoops()
	run.begin(x.tunnel)
	watches.selectServer()
	next.configureIPResolve(watches.echo)

	next.connectedAtUnixMs.Store(time.Now().UnixMilli())
	x.current.Store(next)
	x.tunnel.flows.use(run.feed())
	changeOwnTraffic(change.ownTraffic)
	next.reemitServer()
	x.emitSessionSwap(change.event(swapSwitched, "", ""))
	x.statsMu.Unlock()

	next.startLiveness(watches.link)
	x.retire(current, old, next)
	return nil
}

// sessionDrain is how long a session goes on carrying the flows to its servers
// after another has taken its place, so a request under way can finish.
var sessionDrain = 2 * time.Second

// retiredCloseWait bounds a stop's wait for a session that does not close; its
// close carries on.
var retiredCloseWait = 6 * time.Second

// retiredSession is a session another took the place of, until nothing is left
// of it.
type retiredSession struct {
	run tunnelRun
	// drain ends its flows to servers early, direct the direct ones.
	drain, direct context.CancelFunc
	gone          chan struct{}
}

type retiredSessions struct {
	mu  sync.Mutex
	all []*retiredSession // the earliest first
}

// handoverState is the sessions another took the place of.
type handoverState struct{ retired retiredSessions }

func (r *retiredSessions) snapshot() []*retiredSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*retiredSession(nil), r.all...)
}

func (r *retiredSessions) remove(session *retiredSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, kept := range r.all {
		if kept == session {
			r.all = append(r.all[:i:i], r.all[i+1:]...)
			return
		}
	}
}

// retire lets the session before next end by itself: its flows to servers after
// the drain, and the direct ones when the app closes them. With other rules a
// direct connection may have another way now, so then they go with the drain,
// those of earlier sessions too.
func (x *CoreController) retire(s *engineSession, run tunnelRun, next *engineSession) {
	draining, endDrain := context.WithTimeout(context.Background(), sessionDrain)
	direct, endDirect := context.WithCancel(context.Background())
	session := &retiredSession{run: run, drain: endDrain, direct: endDirect, gone: make(chan struct{})}
	x.retired.mu.Lock()
	earlier := append([]*retiredSession(nil), x.retired.all...)
	x.retired.all = append(x.retired.all, session)
	x.retired.mu.Unlock()
	for _, kept := range append(earlier, session) {
		if kept.run.sharesPeer(next) {
			kept.drain()
		}
	}

	flows, keepDirect := &x.tunnel.flows, s.rules.same(next.rules)
	go func() {
		defer close(session.gone)
		defer x.retired.remove(session)
		defer endDirect()
		defer endDrain()
		<-draining.Done()
		s.over.Store(true)
		run.leaveServers()
		if keepDirect {
			select {
			case <-run.emptied():
			case <-direct.Done():
			}
		} else {
			for _, kept := range earlier {
				kept.direct()
			}
		}
		flows.forget(run.feed())
		run.close()
	}()
}

// endRetiredSessions ends what earlier sessions still carry. The caller holds
// coreMutex, so none is added.
func (x *CoreController) endRetiredSessions() {
	sessions := x.retired.snapshot()
	for _, session := range sessions {
		session.drain()
		session.direct()
	}
	waited := time.NewTimer(retiredCloseWait)
	defer waited.Stop()
	for _, session := range sessions {
		select {
		case <-session.gone:
		case <-waited.C:
			logfmt.Warnf("[Generic] an earlier session did not close within %s; it carries on", retiredCloseWait)
			return
		}
	}
}
