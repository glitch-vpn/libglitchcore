package core

import "testing"

// idleRun is an engine that carries nothing.
type idleRun struct{}

func (idleRun) traffic() (rx, tx uint64) { return 0, 0 }
func (idleRun) close()                   {}

// standIn makes a session with no engine behind it the current one.
func (x *CoreController) standIn(engine string, mark int64) *engineSession {
	s := &engineSession{x: x, engine: engine, mark: mark, run: idleRun{}}
	x.current.Store(s)
	return s
}

// newTestSession is the current session of a controller of its own.
func newTestSession() *engineSession { return new(CoreController).standIn("test", 0) }

// runsUnder: the engine's instance is up, started under that generation.
func (x *CoreController) runsUnder(engine string, mark int64) bool {
	s := x.current.Load()
	return s != nil && s.engine == engine && s.mark == mark
}

// closeCurrent ends whatever session a test left.
func (x *CoreController) closeCurrent() {
	x.stopStats()
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	x.closeCurrentLocked()
}

func TestTunPacketSize_TakesUpTo16000(t *testing.T) {
	t.Setenv("GLITCH_TUN2SOCKS_MTU", "")
	if mtu, _ := currentTun2SocksConfig(); mtu != defaultTunMTU {
		t.Fatalf("the default MTU is %d", mtu)
	}
	applyTun2SocksConfig(9000, 0)
	if mtu, _ := currentTun2SocksConfig(); mtu != 9000 {
		t.Fatalf("MTU is %d, want 9000", mtu)
	}
	applyTun2SocksConfig(16000, 0)
	if mtu, _ := currentTun2SocksConfig(); mtu != 16000 {
		t.Fatalf("MTU is %d, want 16000", mtu)
	}
	applyTun2SocksConfig(16001, 0)
	applyTun2SocksConfig(1199, 0)
	if mtu, _ := currentTun2SocksConfig(); mtu != 16000 {
		t.Fatalf("a size outside 1200 to 16000 changed the MTU to %d", mtu)
	}
}

// startOnly is a start with no request around it, as its goroutine runs it.
func startOnly(x *CoreController, engine string, links []string, tun *tunCopy, opts engineOpts, mark int64) error {
	opts.tunMTU, _ = currentTun2SocksConfig()
	s := &engineSession{x: x, engine: engine, mark: mark, links: links, opts: opts}
	return x.runStart(s, func() error { return testLaunches[engine](x, s, tun) })
}

// testLaunches are the starts of the engines this composition links.
var testLaunches = map[string]func(x *CoreController, s *engineSession, tun *tunCopy) error{}
