package core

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

// startOnly is a start with no request around it, as its goroutine runs it.
func startOnly(x *CoreController, engine string, links []string, tun *tunCopy, opts engineOpts, mark int64) error {
	opts.tunMTU, _ = currentTun2SocksConfig()
	s := &engineSession{x: x, engine: engine, mark: mark, links: links, opts: opts}
	return x.runStart(s, func() error { return testLaunches[engine](x, s, tun) })
}

// testLaunches are the starts of the engines this composition links.
var testLaunches = map[string]func(x *CoreController, s *engineSession, tun *tunCopy) error{}
