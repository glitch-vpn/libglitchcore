// Package pinger measures per-link url-test latency, and dials through one link,
// without a running engine or TUN.
package pinger

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

const (
	defaultProbeURL  = "https://www.gstatic.com/generate_204"
	defaultTimeoutMs = 5000

	// Probe this many times on a keep-alive transport and report the min: the
	// first sample pays the handshake, later ones reuse the warm transport.
	probeSamples = 3
)

// Engine, when set, is the engine the caller pinned ("xray" or "mihomo"): every
// link is measured on it alone, and a link it cannot carry is reported
// unreachable, never on another engine, but for the server of a session that
// runs: its number is the session's. Empty keeps the per-link choice.
type Request struct {
	Engine      string          `json:"engine,omitempty"`
	Links       []string        `json:"links"`
	ProbeURL    string          `json:"probeUrl"`
	TimeoutMs   int             `json:"timeoutMs"`
	Concurrency int             `json:"concurrency"`
	RunID       string          `json:"runId,omitempty"`
	Cancel      string          `json:"cancel,omitempty"`
	OwnTraffic  json.RawMessage `json:"ownTraffic,omitempty"`
	// CheckCut asks a server that answered for as much as a cut would stop, which
	// takes some thirty times the bytes of the delay alone.
	CheckCut bool `json:"checkCut,omitempty"`
	// SessionSettings are no part of the request on the wire: cmd/cutcount sets them.
	SessionSettings `json:"-"`

	// Way is nil where the process's own sockets reach a server directly.
	Way Way `json:"-"`
	// Admit is asked before a link is opened, nil for a link nobody else uses.
	// Its error is the link's result.
	Admit func(ctx context.Context, link string) (*Admission, error) `json:"-"`
	// ThroughTunnel, when set, says that a socket without a Way enters the
	// session's tunnel. A ping then goes through the server in use, whose cut
	// would be read as every server's.
	ThroughTunnel func() bool `json:"-"`
}

// Admission is how a link is measured whose server may be in use. A nil one is
// a link like any other.
type Admission struct {
	// Within ends the ping when it has to give way.
	Within context.Context
	// Through is a session's own way to the server, nil to open the link.
	Through *Dialer
	// Void says that a failure tells nothing about the server.
	Void func() bool
	// Done is called once nothing the ping opened is left.
	Done func()
}

// SessionSettings are the session's options that change how a server is dialled.
type SessionSettings struct {
	Fingerprint    string
	MuxConcurrency int
	// ServersOnly holds the engine's sockets to the link's servers, the lookup of
	// their names apart: a link whose ECH list has to be asked for is refused with
	// ErrECHLookup. It is for the traffic block, which lets the process's sockets out.
	ServersOnly bool
}

// Way is how a socket to a server leaves a machine whose own routes lead into a
// tunnel: the address to dial and the interface to bind to, "" for none.
type Way func(ctx context.Context, host string) (address netip.Addr, interfaceName string, err error)

// ErrNotMeasured is the result of a link that was not measured, which says
// nothing about its server.
var ErrNotMeasured = errors.New("not_measured")

// ErrECHLookup is ErrNotMeasured for a link whose ECH config list somebody other
// than its server would be asked for.
var ErrECHLookup = fmt.Errorf("%w: its ECH config list has to be looked up", ErrNotMeasured)

// HasOwnTraffic treats JSON null and whitespace as absent.
func (r Request) HasOwnTraffic() bool {
	raw := bytes.TrimSpace(r.OwnTraffic)
	return len(raw) > 0 && !bytes.Equal(raw, []byte("null"))
}

type Result struct {
	Index   int    `json:"index"`
	Engine  string `json:"engine"`
	Alive   bool   `json:"alive"`
	DelayMs int64  `json:"delayMs"`
	Error   string `json:"error,omitempty"`
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// dialOpener starts what a dial through one link needs and returns the dial
// with the call that ends it. resolveAtDial leaves the server's name for each
// dial to resolve, where an engine would otherwise resolve it once on opening;
// mihomo always does. A nil way leaves the sockets to the machine's routes.
type dialOpener func(ctx context.Context, link string, settings SessionSettings, way Way, resolveAtDial bool) (dial dialFunc, release func(), err error)

type linkEngine struct {
	engine string
	match  func(trimmed, lower string) bool
	open   dialOpener
	// oneTunnel says that the server keeps one tunnel per pair of keys, so each
	// opening of the link would silence the one before it.
	oneTunnel func(link string) bool
	// inTheClear is SendsInTheClear for a link this engine carries.
	inTheClear func(link string) bool
}

// Specific engines first; mihomo fallback covers the rest (or all, without xray).
var (
	linkEngines []linkEngine
	fallback    *linkEngine
)

// shareOverRun begins what the pings of one run have in common, and ends it.
var shareOverRun = func(ctx context.Context) (run context.Context, end func()) { return ctx, func() {} }

func registerLinkEngine(e linkEngine) { linkEngines = append(linkEngines, e) }

func setFallbackLinkEngine(e linkEngine) { fallback = &e }

// fallsBack marks an engine's refusal of a link for something it lacks, not for
// the link's safety: the fallback engine may carry it intact.
type fallsBack struct{ error }

func (e fallsBack) Unwrap() error { return e.error }

func lookup(link string) *linkEngine {
	trimmed := strings.TrimSpace(link)
	lower := strings.ToLower(trimmed)
	for i := range linkEngines {
		if linkEngines[i].match(trimmed, lower) {
			return &linkEngines[i]
		}
	}
	if fallback != nil && fallback.match(trimmed, lower) {
		return fallback
	}
	return nil
}

// lookupOn is lookup for a pinned engine: that engine if it carries the link,
// else none. Never a fallback to another engine.
func lookupOn(pinned, link string) *linkEngine {
	trimmed := strings.TrimSpace(link)
	lower := strings.ToLower(trimmed)
	for i := range linkEngines {
		if linkEngines[i].engine == pinned {
			if linkEngines[i].match(trimmed, lower) {
				return &linkEngines[i]
			}
			return nil
		}
	}
	if fallback != nil && fallback.engine == pinned && fallback.match(trimmed, lower) {
		return fallback
	}
	return nil
}

var (
	errUnsupportedLink = errors.New("unsupported link scheme")
	errNotCarried      = errors.New("link not carried by the pinned engine")
)

// dialFor opens a dial through link on the pinned engine alone, or on the
// link's own with the fallback for a capability it lacks. The engine's name
// comes back with a refusal too.
func dialFor(ctx context.Context, pinned, link string, settings SessionSettings, way Way, resolveAtDial bool) (engine string, dial dialFunc, release func(), err error) {
	pinned = strings.TrimSpace(pinned)
	var chosen *linkEngine
	if pinned != "" {
		if chosen = lookupOn(pinned, link); chosen == nil {
			return pinned, nil, nil, errNotCarried
		}
	} else if chosen = lookup(link); chosen == nil {
		return "", nil, nil, errUnsupportedLink
	}

	dial, release, err = chosen.open(ctx, link, settings, way, resolveAtDial)
	var refused fallsBack
	if trimmed := strings.TrimSpace(link); errors.As(err, &refused) && pinned == "" && fallback != nil &&
		fallback.match(trimmed, strings.ToLower(trimmed)) {
		chosen = fallback
		dial, release, err = chosen.open(ctx, link, settings, way, resolveAtDial)
	}
	return chosen.engine, dial, release, err
}

// SendsInTheClear says that whoever is on the way to the link's server reads which
// host a connection through it is for, or may: a link that an engine panics on is
// not known to hide it.
func SendsInTheClear(link string) (inTheClear bool) {
	defer catchPanic(&inTheClear, true)
	engines := linkEngines
	if fallback != nil {
		engines = append(slices.Clone(engines), *fallback)
	}
	trimmed := strings.TrimSpace(link)
	lower := strings.ToLower(trimmed)
	return slices.ContainsFunc(engines, func(e linkEngine) bool {
		return e.inTheClear != nil && e.match(trimmed, lower) && e.inTheClear(link)
	})
}

// Dialer dials through one link until Release, with no listener, session or TUN.
type Dialer struct {
	// Engine is "xray" or "mihomo".
	Engine  string
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Release func()
}

// NewDialer is for a dial that stays open: it resolves the server's name at each
// dial, not once, since the address it got at the start can stop being that
// server's (a tunnel's fake-ip pool restarts). ctx bounds the opening alone. An
// engine that panics in the opening, a dial or a connection fails that alone. A
// way leads past the traffic block: the engine's sockets go to the link's servers
// alone.
func NewDialer(ctx context.Context, pinned, link string, way Way) (_ *Dialer, err error) {
	defer catchPanic(&err, ErrNotMeasured)
	engine, dial, release, err := dialFor(ctx, pinned, link, SessionSettings{ServersOnly: way != nil}, way, true)
	if err != nil {
		return nil, err
	}
	return Guard(&Dialer{Engine: engine, Dial: dial, Release: release}), nil
}

// Guard has an engine that panics in a dial, a connection or the release fail
// that alone.
func Guard(d *Dialer) *Dialer {
	return &Dialer{Engine: d.Engine, Dial: caughtDial(d.Dial), Release: func() {
		var err error
		defer catchPanic(&err, nil)
		d.Release()
	}}
}

// Open opens link as a ping does, on the pinned engine or on the link's own.
func Open(ctx context.Context, pinned, link string, settings SessionSettings) (*Dialer, error) {
	engine, dial, release, err := dialFor(ctx, pinned, link, settings, nil, false)
	if err != nil {
		return nil, err
	}
	return &Dialer{Engine: engine, Dial: dial, Release: release}, nil
}

// Measure: results are index-aligned; a dead link sets Alive=false, doesn't fail the batch.
func Measure(req Request) []Result {
	return MeasureWithManagedLinks(req, nil)
}

type managedLinkOpener = func(context.Context, string, string) (*Dialer, error)

func MeasureWithManagedLinks(req Request, open managedLinkOpener) []Result {
	return MeasureWithResults(context.Background(), req, open, nil)
}

func MeasureWithResults(parent context.Context, req Request, open managedLinkOpener, onResult func(Result)) []Result {
	parent, end := shareOverRun(parent)
	defer end()
	probeURL := strings.TrimSpace(req.ProbeURL)
	if probeURL == "" {
		probeURL = defaultProbeURL
	}
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if req.TimeoutMs <= 0 {
		timeout = defaultTimeoutMs * time.Millisecond
	}
	results := make([]Result, len(req.Links))
	measured := make([]bool, len(req.Links))
	sem := make(chan struct{}, min(pingConcurrency(req.Concurrency, len(req.Links)), len(req.Links)))
	var wg sync.WaitGroup

schedule:
	for i, link := range req.Links {
		select {
		case <-parent.Done():
			break schedule
		case sem <- struct{}{}:
		}
		if parent.Err() != nil {
			break
		}
		wg.Add(1)
		go func(i int, link string) {
			defer wg.Done()
			defer func() { <-sem }()

			if parent.Err() != nil {
				return
			}
			result := measureLink(parent, timeout, req, i, link, probeURL, open)
			results[i] = result
			measured[i] = true
			if onResult != nil {
				onResult(result)
			}
		}(i, link)
	}

	wg.Wait()
	if parent.Err() != nil {
		finished := results[:0]
		for i, result := range results {
			if measured[i] {
				finished = append(finished, result)
			}
		}
		return finished
	}
	return results
}

func measureLink(parent context.Context, timeout time.Duration, req Request, index int, link, probeURL string, open managedLinkOpener) (result Result) {
	defer catchPanic(&result, Result{Index: index, Error: ErrNotMeasured.Error()})
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var engine string
	var dial dialFunc
	var release func()
	var err error
	var admitted *Admission
	if req.Admit != nil {
		admitted, err = req.Admit(ctx, link)
	}
	if admitted != nil {
		defer admitted.Done()
		ctx = admitted.Within
	}
	if err != nil {
		// not to be opened
	} else if admitted != nil && admitted.Through != nil {
		engine, dial, release = admitted.Through.Engine, admitted.Through.Dial, admitted.Through.Release
	} else if !req.HasOwnTraffic() {
		engine, dial, release, err = dialFor(ctx, req.Engine, link, req.SessionSettings, req.Way, false)
	} else {
		engine = strings.TrimSpace(req.Engine)
		if engine == "" {
			if chosen := lookup(link); chosen != nil {
				engine = chosen.engine
			}
		}
		if open == nil || engine == "" {
			err = owntraffic.Unsupported
		} else {
			var managed *Dialer
			managed, err = open(ctx, engine, link)
			if err == nil {
				dial, release = managed.Dial, managed.Release
			}
		}
	}
	result = Result{Index: index, Engine: engine}
	var delay time.Duration
	if err == nil {
		delay, err = func() (time.Duration, error) {
			defer release()
			return probe(ctx, probeURL, dial)
		}()
	}
	if err == nil && admitted == nil && req.canCheckCarry(engine, link, probeURL) {
		again := func(ctx context.Context) (dialFunc, func(), error) {
			_, dial, release, err := dialFor(ctx, engine, link, req.SessionSettings, req.Way, false)
			return dial, release, err
		}
		switch verdict := checkCarry(parent, again, probeURL, carrySilence); {
		case verdict == carryCut && !req.throughTunnel():
			err = ErrCut
		case verdict == carryUnknown && parent.Err() != nil:
			err = ErrNotMeasured // its caller stopped the run in the middle of the check
		}
	}
	if errors.Is(err, ErrNotMeasured) || err != nil && admitted != nil && admitted.Void() {
		err = ErrNotMeasured
	}
	if err != nil {
		// A parse error quotes the link it rejected.
		result.Error = logfmt.Scrub(err.Error())
		return result
	}
	result.Alive = true
	result.DelayMs = delay.Milliseconds()
	return result
}

func (r Request) throughTunnel() bool {
	return r.Way == nil && r.ThroughTunnel != nil && r.ThroughTunnel()
}

func (r Request) canCheckCarry(engine, link, probeURL string) bool {
	if !r.CheckCut || !steadyPages[probeURL] || r.HasOwnTraffic() || r.throughTunnel() {
		return false
	}
	carrier := lookupOn(engine, link)
	return carrier != nil && (carrier.oneTunnel == nil || !carrier.oneTunnel(link))
}

// catchPanic keeps an engine's panic to the link it came from. One in a goroutine
// the engine began itself is out of reach and ends the process.
func catchPanic[T any](outcome *T, notMeasured T) {
	if fault := recover(); fault != nil {
		logfmt.Errorf("[link] an engine panicked with a %T", fault)
		*outcome = notMeasured
	}
}

func caughtDial(dial dialFunc) dialFunc {
	return func(ctx context.Context, network, address string) (conn net.Conn, err error) {
		defer catchPanic(&err, ErrNotMeasured)
		if conn, err = dial(ctx, network, address); conn != nil {
			conn = caughtConn{conn}
		}
		return conn, err
	}
}

// caughtConn is used by goroutines that are not the ping's own.
type caughtConn struct{ net.Conn }

func (c caughtConn) Read(b []byte) (n int, err error) {
	defer catchPanic(&err, ErrNotMeasured)
	return c.Conn.Read(b)
}

func (c caughtConn) Write(b []byte) (n int, err error) {
	defer catchPanic(&err, ErrNotMeasured)
	return c.Conn.Write(b)
}

func (c caughtConn) Close() (err error) {
	defer catchPanic(&err, ErrNotMeasured)
	return c.Conn.Close()
}

// CloseWrite leaves a connection that has no write half to end as it is.
func (c caughtConn) CloseWrite() (err error) {
	defer catchPanic(&err, ErrNotMeasured)
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}

func probe(ctx context.Context, probeURL string, dial dialFunc) (time.Duration, error) {
	dial = caughtDial(dial)
	transport := &http.Transport{DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
		// Transport detaches dials from the request's cancellation for connection reuse.
		return dial(ctx, network, addr)
	}}
	defer transport.CloseIdleConnections()

	sample := func() (time.Duration, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if err != nil {
			return 0, err
		}
		start := time.Now()
		resp, err := transport.RoundTrip(req) // a redirect is an answer too
		if err != nil {
			return 0, err
		}
		elapsed := time.Since(start)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return elapsed, nil
	}

	best := time.Duration(0)
	got := false
	var lastErr error
	for i := 0; i < probeSamples; i++ {
		if err := ctx.Err(); err != nil {
			lastErr = err
			break
		}
		d, err := sample()
		if err != nil {
			lastErr = err
			if errors.Is(err, ErrNotMeasured) {
				break // a later sample could end as a dead server's does
			}
			continue
		}
		if !got || d < best {
			best, got = d, true
		}
	}
	if !got {
		return 0, lastErr
	}
	return best, nil
}
