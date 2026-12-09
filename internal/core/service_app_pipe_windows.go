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
	mu         sync.Mutex // before pipeAccess.mu, never under it
	n          int
	user       *windows.SID
	generation uint64
	timer      *time.Timer
}

// noteAppEventPipe counts caller while that account is the one served. A
// caller the service does not serve, including an administrator, is not the
// app.
func (a *pipeAccess) noteAppEventPipe(caller pipeCaller) bool {
	a.appPipes.mu.Lock()
	defer a.appPipes.mu.Unlock()
	served, _ := a.current()
	if caller.user == nil || !sameSID(caller.user, served) {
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
// subscription starts appPipeCloseGrace, unless the service itself closed
// the pipe or a quit has already cleared the session.
func (a *pipeAccess) finishAppEventPipe(caller pipeCaller, retired bool) {
	a.appPipes.mu.Lock()
	defer a.appPipes.mu.Unlock()
	if !a.appPipes.dropLocked(caller) {
		return
	}
	served, _ := a.current()
	if retired || a.sessionStart.Load() == nil || !sameSID(a.appPipes.user, served) {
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
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
}

func (p *appEventPipes) armLocked(a *pipeAccess) {
	p.disarmLocked()
	generation := p.generation
	user := p.user
	p.timer = time.AfterFunc(appPipeCloseGrace, func() {
		a.stopSessionIfAppGone(generation, user)
	})
}

// stopSessionIfAppGone stops the session the service holds, through the same
// stop as engine_stop. A quit has already cleared it, and a served user who
// is no longer this one is the user-change rule instead.
func (a *pipeAccess) stopSessionIfAppGone(generation uint64, user *windows.SID) {
	a.appPipes.mu.Lock()
	served, _ := a.current()
	gone := a.appPipes.generation == generation && a.appPipes.n == 0 &&
		sameSID(a.appPipes.user, user) && sameSID(user, served)
	var start *engineSessionStart
	if gone {
		start = a.sessionStart.Load()
		if start == nil || !a.sessionStart.CompareAndSwap(start, nil) {
			gone = false
		}
	}
	a.appPipes.mu.Unlock()
	if !gone {
		return
	}
	logfmt.Warnf("[service] stopping the %s session: the app's event pipe closed", start.engineID)
	stopRunningEngine(start.engineID)
}
