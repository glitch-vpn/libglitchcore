package core

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

// tunnelKeyReaders give the pairs of keys a link opens WireGuard tunnels with,
// one reader for each engine built in.
var tunnelKeyReaders []func(link string) [][2]string

func tunnelKeys(link string) (pairs [][2]string) {
	for _, read := range tunnelKeyReaders {
		pairs = append(pairs, read(link)...)
	}
	for i, pair := range pairs {
		pairs[i][0] = clamped(pair[0])
	}
	return pairs
}

// clamped is a private key as WireGuard uses it: two that differ only in the
// bits it sets are one client to the server.
func clamped(private string) string {
	key := []byte(private)
	if len(key) != 32 {
		return private
	}
	key[0] &= 248
	key[31] = key[31]&127 | 64
	return string(key)
}

// serverDialer is an engine that dials through one server of its pool, by the
// tunnel it has there. Nil for a link that is none of the pool's.
type serverDialer interface {
	dialServer(link string) (dial tunnelDialFunc, release func())
}

// admitPing keeps a ping from greeting a server with the keys of the session's
// tunnel: the server would answer the ping from then on, and the session gets
// nothing until it greets again, some 15 seconds later. The session's own server
// is measured through the session. While one starts its links are not known here,
// so no link with such keys is measured, and a ping under way gives way to it. A
// link relay is held to the same.
func admitPing(ctx context.Context, link string) (*pinger.Admission, error) {
	link = strings.TrimSpace(link)
	keys := tunnelKeys(link)
	if len(keys) == 0 {
		return nil, nil
	}
	start := untilNextStart.Load() // before the look at what runs, so that none slips by
	leave := tunnelPings.enter()
	if sessionStarts() || serviceStarts.Load() > 0 {
		leave()
		return nil, pinger.ErrNotMeasured
	}
	var session *engineSession
	if ctl := globalController.Load(); ctl != nil {
		session = ctl.current.Load()
	}
	void := func() bool { return start.Err() != nil }
	var through *pinger.Dialer
	if session != nil && session.usesKeys(keys) {
		leave()
		leave = func() {}
		run, ok := session.run.(serverDialer)
		if !ok {
			return nil, pinger.ErrNotMeasured
		}
		dial, release := run.dialServer(link)
		if dial == nil {
			return nil, pinger.ErrNotMeasured
		}
		through = &pinger.Dialer{Engine: session.engine, Dial: dial, Release: release}
		void = func() bool { return start.Err() != nil || session.over.Load() }
	}
	within, end := context.WithCancel(ctx)
	unhook := context.AfterFunc(start, end)
	return &pinger.Admission{Within: within, Through: through, Void: void, Done: func() {
		unhook()
		end()
		leave()
	}}, nil
}

func (s *engineSession) usesKeys(keys [][2]string) bool {
	return slices.ContainsFunc(slices.Concat(s.links, s.opts.routing.RoutedLinks()), func(own string) bool {
		return slices.ContainsFunc(tunnelKeys(own), func(pair [2]string) bool { return slices.Contains(keys, pair) })
	})
}

func sessionStarts() bool {
	ctl := globalController.Load()
	return ctl != nil && ctl.starts.any(func(engineStart) bool { return true })
}

// serviceStarts counts the starts and changes the Windows client has asked the
// service for and has no answer to.
var serviceStarts atomic.Int32

// startAfterPings has the service start or change a session once no ping and no
// link relay of this process has a tunnel. A run that begins meanwhile, with no
// service to ask yet, ends with the answer.
func startAfterPings(start func() error) error {
	serviceStarts.Add(1)
	defer serviceStarts.Add(-1)
	endPings()
	defer endPings()
	awaitTunnelPings()
	return start()
}

// tunnelPings are the pings that have, or may open, a WireGuard tunnel of their
// own, in this process or, on Windows, in the service for it.
var tunnelPings pingsUnderWay

type pingsUnderWay struct {
	mu    sync.Mutex
	count int
	none  chan struct{} // closed as the last one leaves, nil while nobody waits
	left  time.Time     // when one last did
}

func (p *pingsUnderWay) enter() (leave func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.count++
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.left = time.Now()
		if p.count--; p.count == 0 && p.none != nil {
			close(p.none)
			p.none = nil
		}
	}
}

// tunnelPingsWait is how long a start waits at most. A ping told to end closes
// its tunnel within milliseconds.
const tunnelPingsWait = 2 * time.Second

// greetingsApart is above the 20 ms within which a WireGuard server ignores a
// second greeting of one client, who then repeats it five seconds later.
const greetingsApart = 50 * time.Millisecond

// awaitTunnelPings has a session greet its server after the pings that endPings
// ended: the server answers whoever greeted it last.
func awaitTunnelPings() {
	pings := &tunnelPings
	pings.mu.Lock()
	if pings.count > 0 {
		if pings.none == nil {
			pings.none = make(chan struct{})
		}
		none := pings.none
		pings.mu.Unlock()
		select {
		case <-none:
		case <-time.After(tunnelPingsWait):
		}
		pings.mu.Lock()
	}
	left := pings.left
	pings.mu.Unlock()
	time.Sleep(greetingsApart - time.Since(left))
}
