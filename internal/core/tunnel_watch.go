//go:build !no_mihomo || (!no_xray && !with_tun2socks)

package core

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	tun "github.com/metacubex/sing-tun"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// routeReader reads the routes that lead into the tunnel's adapter at that moment.
type routeReader func() (map[netip.Prefix]bool, error)

// The tests' seams. A platform with nothing to watch gives a nil reader.
var (
	tunnelWatchInterval = 2 * time.Second
	newRouteReader      = tunnelRouteReader
)

// startWatch has lost called, once, when the adapter no longer has every route
// the options put on it. A tunnel the platform routes is not watched.
func (t *tunnel) startWatch(options tun.Options) {
	if t.outside == nil {
		return
	}
	read, err := newRouteReader()
	if err != nil {
		logfmt.Errorf("[tun] the tunnel's routes are not watched: %v", err)
		return
	}
	if read == nil {
		return
	}
	routes, err := options.BuildAutoRouteRanges(false)
	if err != nil {
		logfmt.Errorf("[tun] the tunnel's routes are not watched: %v", err)
		return
	}
	quit := make(chan struct{})
	t.stopWatch = sync.OnceFunc(func() { close(quit) })
	interval := tunnelWatchInterval
	go func() {
		if routesLost(quit, interval, routes, read) {
			t.lost()
		}
	}()
}

// routesLost returns true once two reads in a row miss a route, and false when
// quit closes. One read can fall in the moment Windows sets the routes anew,
// and a read that failed says nothing.
func routesLost(quit <-chan struct{}, interval time.Duration, routes []netip.Prefix, read routeReader) bool {
	missing := 0
	for {
		// Counted from the last read, so that two are never closer, a resume
		// from sleep included.
		select {
		case <-quit:
			return false
		case <-time.After(interval):
		}
		present, err := read()
		if err != nil {
			continue
		}
		if hasEvery(present, routes) {
			missing = 0
		} else if missing++; missing == 2 {
			return true
		}
	}
}

func hasEvery(present map[netip.Prefix]bool, routes []netip.Prefix) bool {
	for _, route := range routes {
		if !present[route] {
			return false
		}
	}
	return true
}

// endLostTunnel ends the session whose tunnel lost its routes. It is called on
// the tunnel's own watch, which nothing waits for under coreMutex.
func (x *CoreController) endLostTunnel(t *tunnel) {
	x.coreMutex.Lock()
	defer x.coreMutex.Unlock()
	if x.tunnel != t {
		return
	}
	x.turn.Lock()
	s := x.current.Load()
	if s == nil || s.mark != x.sessionGen.Load() {
		x.turn.Unlock()
		return
	}
	message := fmt.Sprintf("[%s] Tunnel lost: its routes are gone", engineDisplayName(s.engine))
	logfmt.Errorf("%s", message)
	changing := x.change != nil
	x.clearSessionChanges()
	x.stopStats()
	ended := x.endCurrentSession()
	x.losingTunnel = true
	// Free while the tunnel closes, for a stop or a start asked for meanwhile.
	x.turn.Unlock()

	x.closeCurrentLocked()
	x.endProxySession()
	if changing {
		finishReplaceStart(s.mark, "the tunnel was lost")
	}

	x.turn.Lock()
	defer x.turn.Unlock()
	x.losingTunnel = false
	if x.sessionGen.Load() != ended || x.starts.any(func(start engineStart) bool { return start.mark >= ended }) {
		return // The stop or the start reports for itself.
	}
	x.emitStatus(EngineError, message)
	x.emitPendingSessionSnapshot("")
}
