// Package pinger measures per-link url-test latency, and dials through one link,
// without a running engine or TUN.
package pinger

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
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
// unreachable, never on another engine. Empty keeps the per-link choice.
type Request struct {
	Engine      string          `json:"engine,omitempty"`
	Links       []string        `json:"links"`
	ProbeURL    string          `json:"probeUrl"`
	TimeoutMs   int             `json:"timeoutMs"`
	Concurrency int             `json:"concurrency"`
	RunID       string          `json:"runId,omitempty"`
	Cancel      string          `json:"cancel,omitempty"`
	OwnTraffic  json.RawMessage `json:"ownTraffic,omitempty"`
	SessionSettings

	// ThroughTunnel, when set, says that a socket of this process enters the
	// session's tunnel. A ping then goes through the server in use, whose cut
	// would be read as every server's.
	ThroughTunnel func() bool `json:"-"`
}

// SessionSettings are what changes how a server is dialled: the session's
// options, under the names EngineStart takes them by, and the way out.
type SessionSettings struct {
	Fingerprint    string `json:"fingerprint,omitempty"`
	MuxConcurrency int    `json:"muxConcurrency,omitempty"`
	// Way is nil where the process's own sockets reach a server directly.
	Way *Way `json:"-"`
}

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
// mihomo always does.
type dialOpener func(ctx context.Context, link string, settings SessionSettings, resolveAtDial bool) (dial dialFunc, release func(), err error)

type linkEngine struct {
	engine string
	match  func(trimmed, lower string) bool
	open   dialOpener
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
func dialFor(ctx context.Context, pinned, link string, settings SessionSettings, resolveAtDial bool) (engine string, dial dialFunc, release func(), err error) {
	pinned = strings.TrimSpace(pinned)
	var chosen *linkEngine
	if pinned != "" {
		if chosen = lookupOn(pinned, link); chosen == nil {
			return pinned, nil, nil, errNotCarried
		}
	} else if chosen = lookup(link); chosen == nil {
		return "", nil, nil, errUnsupportedLink
	}

	dial, release, err = chosen.open(ctx, link, settings, resolveAtDial)
	var refused fallsBack
	if trimmed := strings.TrimSpace(link); errors.As(err, &refused) && pinned == "" && fallback != nil &&
		fallback.match(trimmed, strings.ToLower(trimmed)) {
		chosen = fallback
		dial, release, err = chosen.open(ctx, link, settings, resolveAtDial)
	}
	return chosen.engine, dial, release, err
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
// server's (a tunnel's fake-ip pool restarts).
func NewDialer(pinned, link string) (*Dialer, error) {
	engine, dial, release, err := dialFor(context.Background(), pinned, link, SessionSettings{}, true)
	if err != nil {
		return nil, err
	}
	return &Dialer{Engine: engine, Dial: dial, Release: release}, nil
}

// Open opens link as a ping does, on the pinned engine or on the link's own.
func Open(ctx context.Context, pinned, link string, settings SessionSettings) (*Dialer, error) {
	engine, dial, release, err := dialFor(ctx, pinned, link, settings, false)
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
	sem := make(chan struct{}, min(Concurrency(req.Concurrency, len(req.Links)), len(req.Links)))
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

func measureLink(parent context.Context, timeout time.Duration, req Request, index int, link, probeURL string, open managedLinkOpener) Result {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if req.Way != nil && req.Way.InUse(link) {
		return Result{Index: index, Error: ErrNotMeasured.Error()}
	}
	var engine string
	var dial dialFunc
	var release func()
	var err error
	if !req.HasOwnTraffic() {
		engine, dial, release, err = dialFor(ctx, req.Engine, link, req.SessionSettings, false)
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
	result := Result{Index: index, Engine: engine}
	var delay time.Duration
	if err == nil {
		delay, err = probe(ctx, probeURL, dial)
		release()
	}
	if err == nil && req.canCheckCarry(link, probeURL) {
		again := func(ctx context.Context) (dialFunc, func(), error) {
			opened, err := Open(ctx, req.Engine, link, req.SessionSettings)
			if err != nil {
				return nil, nil, err
			}
			return opened.Dial, opened.Release, nil
		}
		if checkCarry(parent, again, probeURL, carrySilence) == carryCut && !req.throughTunnel() {
			err = ErrCut
		}
	}
	if errors.Is(err, ErrNotMeasured) || err != nil && errors.Is(context.Cause(parent), ErrNotMeasured) {
		result.Error = ErrNotMeasured.Error()
		return result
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

func (r Request) throughTunnel() bool { return r.ThroughTunnel != nil && r.ThroughTunnel() }

// canCheckCarry leaves out a WireGuard link: its server keeps one session per
// key, so each opening would silence the one before it.
func (r Request) canCheckCarry(link, probeURL string) bool {
	return steadyPages[probeURL] && !r.HasOwnTraffic() && !awgconfig.IsLink(strings.TrimSpace(link)) && !r.throughTunnel()
}

func probe(ctx context.Context, probeURL string, dial dialFunc) (time.Duration, error) {
	transport := &http.Transport{DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
		// Transport detaches dials from the request's cancellation for connection reuse.
		return dial(ctx, network, addr)
	}}
	defer transport.CloseIdleConnections()
	// A redirect is an answer. The host it names is not the caller's choice.
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	sample := func() (time.Duration, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if err != nil {
			return 0, err
		}
		start := time.Now()
		resp, err := client.Do(req)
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
