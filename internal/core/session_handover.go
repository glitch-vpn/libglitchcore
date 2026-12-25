//go:build !with_tun2socks && (!no_xray || !no_mihomo)

package core

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

const sessionSwapSupported = true

// This 502 follows a terminal 510 on Android, but may reach a different
// Dart owner. Only the 510 and its replay carry the reason and request ID.
const androidTerminalSwapStatus = `{"androidTerminalSwap":true}`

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
	if stopping && change.mayLack != nil && next != nil {
		x.turn.Unlock()
		lost := geoListsLost(change, current, next, engine)
		x.turn.Lock()
		if x.change != change {
			x.turn.Unlock()
			return
		}
		if len(lost) > 0 {
			x.failChange(change, swapFailedRules, fmt.Sprintf("[%s] Fewer rules: %s", engineDisplayName(next.engine), strings.Join(lost, ", ")))
			finishReplaceStart(current.mark, "the change of session would lose rules")
			x.turn.Unlock()
			return
		}
	}
	if stopping {
		x.statsMu.Lock()
		rx, tx := current.traffic()
		current.parkedTraffic.Store(&sessionTraffic{rx: rx, tx: tx})
		x.statsMu.Unlock()
		x.tunnel.flows.pause()
		current.setOver()
	}
	x.turn.Unlock()
	x.closePendingChange()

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
			if x.completeChange(change, current, next, "") {
				sessionChangeStep("switched")
			}
			return
		}
		failure = startFailureText(engineDisplayName(next.engine), err)
	}

	if !x.changeStands(change) {
		return
	}
	restored := &engineSession{x: x, engine: current.engine, links: current.links, opts: current.opts, leftOut: current.leftOut, tookOver: true, platformTun: current.platformTun}
	run, err := engineRegistry[current.engine].(changingEngine).startOnTunnel(x, restored)
	if err != nil {
		x.retireFailedChange(change, current, swapFailedRestore, startFailureText(engineDisplayName(current.engine), err))
		return
	}
	restored.run = run
	x.completeChange(change, current, restored, failure)
}

// geoListsLost are the lists next would go without and may not. The caller holds
// coreMutex.
func geoListsLost(change *sessionChange, current, next *engineSession, engine changingEngine) []string {
	applyGeoAssetsDir(next.opts.geoAssetsDir)
	defer applyGeoAssetsDir(current.opts.geoAssetsDir)
	_, leftOut := next.opts.routing.WithoutGeoLists(func(kind routing.MatchKind, value string) bool {
		return engine.readGeoListBeside(kind, value) == nil
	})
	return slices.DeleteFunc(leftOut, func(list string) bool { return slices.Contains(change.mayLack, list) })
}

func (x *CoreController) completeChange(change *sessionChange, current, next *engineSession, failure string) bool {
	if !x.confirmChange(change, next) {
		x.retireFailedChange(change, current, swapFailedInterface, "The Android VPN interface could not be verified")
		return false
	}
	if !x.finishChange(change, current, next, failure) {
		closeForChange(next.run)
		return false
	}
	return true
}

var (
	sessionGuardWait = 3 * time.Second
	// An overtaken check can still be inside Android when the new one starts.
	sessionGuardChecks = make(chan struct{}, 2)
)

// Only the pending engine is shared while Android checks the standing interface.
// A stop or newer change can close that engine and proceed while JNI is blocked.
func (x *CoreController) confirmChange(change *sessionChange, next *engineSession) bool {
	confirm := confirmSessionGuard
	if confirm == nil {
		if runtime.GOOS != "android" {
			return true
		}
		closeForChange(next.run)
		return false
	}
	if !x.changeStands(change) {
		closeForChange(next.run)
		return false
	}
	select {
	case sessionGuardChecks <- struct{}{}:
	default:
		closeForChange(next.run)
		return false
	}
	x.pendingChange = next
	x.coreMutex.Unlock()
	deadline := time.Now().Add(sessionGuardWait)
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	result := make(chan bool, 1)
	go func() {
		allowed := confirm(change.id)
		<-sessionGuardChecks
		result <- allowed
	}()
	allowed := false
	select {
	case allowed = <-result:
	case <-timer.C:
	case <-change.done:
	}
	x.coreMutex.Lock()
	if x.pendingChange != next {
		return false
	}
	if !allowed || !time.Now().Before(deadline) {
		x.closePendingChange()
		return false
	}
	x.pendingChange = nil
	return true
}

// The caller holds coreMutex. A rollback can report failure only once the
// reader exits. Stop can still end the session and report an open TUN.
func (x *CoreController) retireFailedChange(change *sessionChange, current *engineSession, reason, message string) {
	x.turn.Lock()
	if x.change != change {
		x.turn.Unlock()
		return
	}
	change.closing = make(chan struct{})
	done := x.beginTunnelClose()
	x.turn.Unlock()

	if done != nil {
		select {
		case <-done:
		case <-change.closing:
			return
		}
	}

	x.turn.Lock()
	defer x.turn.Unlock()
	if x.change != change {
		return
	}
	logfmt.Errorf("Could not continue the session: %s", message)
	x.change = nil
	x.stopStats()
	x.endCurrentSession()
	x.closeCurrentLocked()
	x.endProxySession()
	finishReplaceStart(current.mark, "the change of session failed")
	// Android only enqueues the matching descriptor's release here. Its
	// permission and UID check may still be blocked on a different thread.
	if finishSessionGuard != nil {
		finishSessionGuard(change.id)
	}
	x.emitSessionSwap(change.event(swapFailed, reason, message))
	if runtime.GOOS == "android" {
		message = androidTerminalSwapStatus
	}
	x.emitStatus(EngineError, message)
	x.emitOwedEnd()
}

func (x *CoreController) changeStands(change *sessionChange) bool {
	x.turn.Lock()
	defer x.turn.Unlock()
	return x.change == change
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
	if failure == "" {
		changeOwnTraffic(change.ownTraffic)
	} else {
		InvalidateOwnTraffic()
	}
	x.tunnel.flows.use(run.feed())
	if failure == "" {
		x.change = nil
		next.reemitServer()
		x.emitSessionSwap(change.event(swapSwitched, "", ""))
	} else {
		x.failChange(change, swapFailedStart, failure)
	}
	x.statsMu.Unlock()

	finishReplaceStart(current.mark, "the change of session finished")
	next.resumeLiveness(watches.link)
	return true
}
