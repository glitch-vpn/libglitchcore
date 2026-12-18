//go:build !with_tun2socks && (!no_xray || !no_mihomo)

package core

import (
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

const sessionSwapSupported = true

func sameTunnel(current, next engineOpts) bool { return tunnelSpecOf(current) == tunnelSpecOf(next) }

type tunnelRun interface {
	engineRun
	feed() sessionFlows
	watches() sessionWatches
}

func (x *CoreController) runChange(change *sessionChange, next *engineSession, engine changingEngine) {
	sessionChangeStep("asked")
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()

	x.turn.Lock()
	if x.change != change {
		x.turn.Unlock()
		return
	}
	current := x.current.Load()
	stopping := current.parkedTraffic.Load() == nil
	if stopping {
		x.statsMu.Lock()
		rx, tx := current.traffic()
		current.parkedTraffic.Store(&sessionTraffic{rx: rx, tx: tx})
		x.statsMu.Unlock()
		x.tunnel.flows.pause()
		current.over.Store(true)
	}
	x.turn.Unlock()

	if stopping {
		sessionChangeStep("stopping")
		current.pauseLiveness()
		current.stopSelectionWatch()
		current.pauseIPResolve()
		closeForChange(current.run)
		rx, tx := current.run.traffic()
		current.parkedTraffic.Store(&sessionTraffic{rx: rx + current.priorTraffic.rx, tx: tx + current.priorTraffic.tx})
		sessionChangeStep("stopped")
	}

	failure := change.invalid
	if failure == "" && x.changeStands(change) {
		sessionChangeStep("preparing")
		if !x.changeStands(change) {
			return
		}
		run, err := engine.startOnTunnel(x, next)
		if err == nil {
			next.run = run
			sessionChangeStep("prepared")
			if x.finishChange(change, current, next, "") {
				sessionChangeStep("switched")
			} else {
				closeForChange(run)
			}
			return
		}
		failure = startFailureText(engineDisplayName(next.engine), err)
	}

	if !x.changeStands(change) {
		return
	}
	restored := &engineSession{x: x, engine: current.engine, links: current.links, opts: current.opts, tookOver: true}
	run, err := engineRegistry[current.engine].(changingEngine).startOnTunnel(x, restored)
	if err != nil {
		x.turn.Lock()
		defer x.turn.Unlock()
		if x.change == change {
			logfmt.Errorf("Could not restart %s: %s", current.engine, logfmt.Scrub(err.Error()))
			x.failChange(change, failure)
			finishReplaceStart(current.mark, "the change of session failed")
		}
		return
	}
	restored.run = run
	if !x.finishChange(change, current, restored, failure) {
		closeForChange(run)
	}
}

func (x *CoreController) changeStands(change *sessionChange) bool {
	x.turn.Lock()
	defer x.turn.Unlock()
	return x.change == change
}

func closeForChange(run engineRun) {
	if waiting, ok := run.(interface{ closeAndWait() }); ok {
		waiting.closeAndWait()
		return
	}
	run.close()
}

func (x *CoreController) finishChange(change *sessionChange, current, next *engineSession, failure string) bool {
	x.turn.Lock()
	defer x.turn.Unlock()
	if x.change != change || !x.sessionGen.CompareAndSwap(current.mark, current.mark+1) {
		return false
	}
	next.mark = current.mark + 1
	run := next.run.(tunnelRun)
	watches := run.watches()
	watches.selectServer()
	next.configureIPResolve(watches.echo)

	x.statsMu.Lock()
	if failure == "" {
		next.connectedAtUnixMs.Store(time.Now().UnixMilli())
	} else {
		next.priorTraffic = *current.parkedTraffic.Load()
		next.connectedAtUnixMs.Store(current.connectedAtUnixMs.Load())
		next.linkState.Store(current.linkState.Load())
		next.linkProbeMs.Store(current.linkProbeMs.Load())
		if selection, ok := current.serverSelJSON.Load().(string); ok {
			next.serverSelJSON.Store(selection)
		}
		next.restoreIPResolveState(current)
	}
	x.current.Store(next)
	x.tunnel.flows.use(run.feed())
	if failure == "" {
		x.change = nil
		changeOwnTraffic(change.ownTraffic)
		next.reemitServer()
		x.emitSessionSwap(change.event(swapSwitched, "", ""))
	} else {
		x.failChange(change, failure)
	}
	x.statsMu.Unlock()

	finishReplaceStart(current.mark, "the change of session finished")
	next.resumeLiveness(watches.link)
	return true
}
