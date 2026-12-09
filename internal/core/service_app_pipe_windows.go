//go:build service && windows

package core

import (
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// appPipeCloseGrace is how long the session outlives the served user's last
// event subscription. The client holds that subscription for the whole life
// of the process; the command pipe is opened per command and closed. A
// relaunch or an update subscribes again inside this wait, and a crash or a
// kill does not. A quit has already stopped the session on its own.
var appPipeCloseGrace = 10 * time.Second

// appEventPipes counts the served user's open event subscriptions and the
// grace that runs once the last of them closes.
type appEventPipes struct {
	mu         sync.Mutex // after pipeAccess.mu, never around it
	n          int
	user       *windows.SID
	generation uint64
	timer      *time.Timer
	session    *engineSessionStart // the session the armed timer may stop
	stopping   bool                // the service is shutting down; do not arm
}

// noteAppEventPipe counts caller while that account is the one served. The
// caller holds pipeAccess.mu, so the served user cannot change underneath the
// count. A caller the service does not serve, including an administrator, is
// not the app.
func (a *pipeAccess) noteAppEventPipe(caller pipeCaller) bool {
	a.appPipes.mu.Lock()
	defer a.appPipes.mu.Unlock()
	if caller.user == nil || !sameSID(caller.user, a.servedUser) {
		return false
	}
	if !sameSID(a.appPipes.user, caller.user) {
		a.appPipes.n = 0
		a.appPipes.user = caller.user
	}
	a.appPipes.n++
	a.appPipes.disarmLocked()
	return true
}

// finishAppEventPipe drops the count noteAppEventPipe took. The last
// subscription starts the grace. retired is the service closing the pipe
// because the caller is no longer admitted; that note disarmed the grace, so
// this still starts it when the starter is served again. hubClosed is the hub
// dropping a reader that stalled, which is not the app leaving.
func (a *pipeAccess) finishAppEventPipe(caller pipeCaller, retired, hubClosed bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	a.appPipes.mu.Lock()
	defer a.appPipes.mu.Unlock()
	if !a.appPipes.dropLocked(caller) {
		return
	}
	if a.appPipes.stopping || (hubClosed && !retired) {
		return
	}
	if a.sessionStart.Load() == nil || !sameSID(a.appPipes.user, a.servedUser) {
		return
	}
	a.appPipes.armLocked(a)
}

func (p *appEventPipes) dropLocked(caller pipeCaller) bool {
	if p.n == 0 || !sameSID(caller.user, p.user) {
		return false
	}
	p.n--
	return p.n == 0
}

func (p *appEventPipes) disarmLocked() {
	p.generation++
	p.session = nil
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
}

// armLocked pins the session recorded now. The timer stops that session only,
// and only while it is still the one recorded.
func (p *appEventPipes) armLocked(a *pipeAccess) {
	if p.stopping {
		p.disarmLocked()
		return
	}
	session := a.sessionStart.Load()
	if session == nil {
		return
	}
	p.disarmLocked()
	p.session = session
	generation := p.generation
	user := p.user
	p.timer = time.AfterFunc(appPipeCloseGrace, func() {
		a.stopSessionIfAppGone(generation, user, session)
	})
}

// disarmAppPipeGrace forgets a pending grace. The caller holds pipeAccess.mu.
func (a *pipeAccess) disarmAppPipeGrace() {
	a.appPipes.mu.Lock()
	a.appPipes.disarmLocked()
	a.appPipes.mu.Unlock()
}

// armAppPipeGraceIfStarterUnsubscribed starts the grace when the account now
// served is the one that started the session and has no subscription counted.
// The caller holds pipeAccess.mu. A switch away and back spends the old wait;
// the app could not subscribe while it was not served.
func (a *pipeAccess) armAppPipeGraceIfStarterUnsubscribed() {
	a.appPipes.mu.Lock()
	defer a.appPipes.mu.Unlock()
	if a.appPipes.stopping {
		return
	}
	start := a.sessionStart.Load()
	if start == nil || !sameSID(start.starter, a.servedUser) {
		return
	}
	if a.appPipes.n > 0 && sameSID(a.appPipes.user, a.servedUser) {
		return
	}
	a.appPipes.n = 0
	a.appPipes.user = a.servedUser
	a.appPipes.armLocked(a)
}

// stopAppPipeWatch is service shutdown: the grace must not stop the engine
// the shutdown itself stops, and a pipe that closes on the way down must not
// arm another.
func (a *pipeAccess) stopAppPipeWatch() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.appPipes.mu.Lock()
	a.appPipes.stopping = true
	a.appPipes.disarmLocked()
	a.appPipes.mu.Unlock()
}

// stopSessionIfAppGone stops the session the grace was armed for, through the
// same stop as engine_stop. pipeAccess.mu is the lock engine_start and a
// change of served user take, so the stop cannot overlap either. A quit, a
// newer session, or a served user who is no longer this one leaves it.
func (a *pipeAccess) stopSessionIfAppGone(generation uint64, user *windows.SID, session *engineSessionStart) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.appPipes.mu.Lock()
	fired := a.appPipes.generation == generation && a.appPipes.session == session
	if fired {
		a.appPipes.timer = nil
		a.appPipes.session = nil
	}
	stop := fired && !a.appPipes.stopping && a.appPipes.n == 0 &&
		sameSID(a.appPipes.user, user) && sameSID(user, a.servedUser) &&
		a.sessionStart.CompareAndSwap(session, nil)
	a.appPipes.mu.Unlock()
	if !stop {
		return
	}
	logfmt.Warnf("[service] stopping the %s session: the app's event pipe closed", session.engineID)
	stopRunningEngine(session.engineID)
}
