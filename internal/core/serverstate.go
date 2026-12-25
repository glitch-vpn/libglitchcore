package core

import (
	"errors"
	"fmt"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
)

// GetObservation/Now() read cached health-check state - a short poll is cheap.
var selectionWatchInterval = 5 * time.Second

// Deduped by payload; a mid-session change of the picked server also
// invalidates the external IP.
func (s *engineSession) setServerSelection(sel *serverinfo.Selection) {
	msg, err := sel.JSON()
	if err != nil {
		logfmt.Errorf("[server] selection marshal failed: %v", err)
		return
	}
	prev, _ := s.serverSelJSON.Load().(string)
	if prev == msg {
		return
	}
	s.serverSelJSON.Store(msg)
	s.emit(ServerEvent, msg)
	s.noteExitSelection(prev, sel)
	if prev != "" {
		s.triggerIPResolve("server-change")
	}
}

// replaySession re-emits the live session's full view (connected, server/IP
// state) and (re)starts stats - a fresh client restores without connect().
// False when no session runs, starts or ends in this process.
func (x *CoreController) replaySession() bool {
	x.replayHotspot()
	x.replayTrafficBlock()
	x.turn.Lock()
	defer x.turn.Unlock()
	s := x.current.Load()
	if s == nil {
		x.replayOwnTraffic()
	}
	if !x.connected(s) {
		return x.replayUnconnected(s)
	}
	if x.change != nil && x.change.closing != nil {
		x.snapshotPending = true
		return true
	}
	x.emitStatus(EngineConnected, fmt.Sprintf("[%s] Connected (already running)", engineDisplayName(s.engine)))
	x.reemitSessionState(s)
	if x.change != nil {
		x.emitSessionSwap(x.change.opening)
	}
	x.emitSessionSnapshot(s.engine)
	x.startStats(time.Second)
	return true
}

// replayUnconnected replays a start as Connecting and a stop as
// Disconnecting. The event that ends either goes to whoever is attached by
// then, with the snapshot owed here. A tunnel being lost is replayed as nothing
// until its error. Caller holds turn.
func (x *CoreController) replayUnconnected(s *engineSession) bool {
	// A start whose stop or failure was reported has left its generation,
	// though it is in flight until it returns.
	if engine, ok := x.starts.startingUnder(x.sessionGen.Load()); ok {
		x.emitStatus(EngineConnecting, fmt.Sprintf("[%s] Connecting", engineDisplayName(engine)))
	} else if x.stopping > 0 {
		x.emitStatus(EngineDisconnecting, fmt.Sprintf("[%s] Disconnecting", x.stoppingLabel))
	} else if s == nil && !x.losingTunnel {
		// A Windows client replays the service after checking for a local proxy.
		if !useServiceIPC {
			x.emitSessionSnapshot("")
		}
		return false
	}
	x.snapshotPending = true
	return true
}

// For clients attaching to an already-running engine.
func (x *CoreController) reemitSessionState(s *engineSession) {
	x.replayOwnTraffic()
	s.reemitServer()
	if addresses, _ := s.ipStateJSON.Load().(string); addresses != "" {
		s.emit(IPEvent, s.withCurrentIPv6Verdict(addresses))
	}
}

func (s *engineSession) reemitServer() {
	if selection, _ := s.serverSelJSON.Load().(string); selection != "" {
		s.emit(ServerEvent, selection)
	}
}

// errSessionEnded is what an in-process dial captured by a session returns
// once the session is over.
var errSessionEnded = errors.New("session ended")

// endCurrentSession moves the controller to the next generation, which it
// returns, and begins the current session's end. A leaked liveness prober
// would report the physical NIC as the tunnel and publish the user's real
// address as the exit IP.
func (x *CoreController) endCurrentSession() int64 {
	gen := x.sessionGen.Add(1)
	InvalidateOwnTraffic()
	x.giveUpPreparing()
	if s := x.current.Load(); s != nil {
		s.end()
	}
	return gen
}

// current returns an index into base.Servers, or -1 for "unknown" - the last
// emitted pick is kept, so transient observatory gaps don't flap.
func (s *engineSession) startSelectionWatch(base serverinfo.Selection, current func() int) {
	s.stopSelectionWatch()
	quit := make(chan struct{})
	done := make(chan struct{})
	s.loopsMu.Lock()
	s.selWatchQuit, s.selWatchDone = quit, done
	s.loopsMu.Unlock()
	go func() {
		defer close(done)
		ticker := time.NewTicker(selectionWatchInterval)
		defer ticker.Stop()
		last := -1
		for {
			select {
			case <-quit:
				return
			case <-ticker.C:
			}
			idx := current()
			if idx < 0 || idx >= len(base.Servers) || idx == last {
				continue
			}
			last = idx
			sel := base
			picked := base.Servers[idx]
			sel.Selected = &picked
			s.setServerSelection(&sel)
		}
	}()
}

// Swap the pointers out under the lock, then close and wait outside it, so a
// second concurrent stop finds nil instead of double-closing quit.
func (s *engineSession) stopSelectionWatch() {
	s.loopsMu.Lock()
	quit, done := s.selWatchQuit, s.selWatchDone
	s.selWatchQuit, s.selWatchDone = nil, nil
	s.loopsMu.Unlock()
	if quit == nil {
		return
	}
	close(quit)
	if done != nil {
		<-done
	}
}
