package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

const defaultLivenessProbeURL = "https://www.gstatic.com/generate_204"

var (
	errResetRequested = errors.New("server socket reset requested")
	errResetDue       = errors.New("server socket reset due")
)

var downResetDelays = [...]time.Duration{10 * time.Second, 30 * time.Second, 60 * time.Second}

// downResetHold is how long the link must stay up before the reset schedule
// is dropped. A fall back to down sooner continues the schedule.
const downResetHold = 60 * time.Second

// livenessTimings are the loop's waits. Each is a default a caller changes
// through the EngineStart option named in its comment.
type livenessTimings struct {
	// probeTimeout ("livenessProbeTimeoutSec", 2-30) is how long one probe waits
	// for an answer.
	probeTimeout time.Duration
	// quick ("livenessQuickIntervalSec", 1-30) is the wait before a probe that
	// follows a failed one, and the first wait between probes while the link
	// reads down, which doubles from there up to idle.
	quick time.Duration
	// idle ("livenessIntervalSec", 10-300) is the longest an idle tunnel goes
	// without proof of life before it is probed.
	idle time.Duration
	// silence ("livenessSilenceSec", 1-30) is how long the tunnel may send and
	// get nothing back before it is probed. It is also how often the traffic
	// counters are read. A tunnel that goes on sending and hearing nothing is
	// asked about after twice that, and so on up to idle.
	silence time.Duration
	// stall ("livenessStallSec", 1-30) is how long a probe may go unanswered
	// before a second one starts beside it.
	stall time.Duration
}

func defaultLivenessTimings() livenessTimings {
	return livenessTimings{
		probeTimeout: 8 * time.Second,
		quick:        2 * time.Second,
		idle:         30 * time.Second,
		silence:      3 * time.Second,
		stall:        3 * time.Second,
	}
}

// livenessTimingsFromOpts reads the timings from the start options; a value
// that is absent or outside its range leaves the default.
func livenessTimingsFromOpts(o map[string]string) livenessTimings {
	t := defaultLivenessTimings()
	read := func(key string, min, max int, into *time.Duration) {
		if sec := intOpt(o[key]); sec >= min && sec <= max {
			*into = time.Duration(sec) * time.Second
		}
	}
	read("livenessProbeTimeoutSec", 2, 30, &t.probeTimeout)
	read("livenessQuickIntervalSec", 1, 30, &t.quick)
	read("livenessIntervalSec", 10, 300, &t.idle)
	read("livenessSilenceSec", 1, 30, &t.silence)
	read("livenessStallSec", 1, 30, &t.stall)
	return t
}

// probeRound runs one probe, and, with second, another beside it if the first
// has not answered within timings.stall. Any answer ends the round as a
// success. Otherwise failures counts the probes that failed and err is the first
// one's error; a probe that failed before the stall counts alone, and the caller
// retries it after the quick interval.
func probeRound(ctx context.Context, timings livenessTimings, second bool, probe func(ctx context.Context) (time.Duration, error), reset <-chan struct{}) (elapsed time.Duration, failures int, err error) {
	type outcome struct {
		elapsed time.Duration
		err     error
	}
	round, cancelRound := context.WithCancel(ctx)
	var running sync.WaitGroup
	defer running.Wait()
	defer cancelRound()
	outcomes := make(chan outcome, 2)
	launch := func() {
		running.Add(1)
		go func() {
			defer running.Done()
			attempt, cancel := context.WithTimeout(round, timings.probeTimeout)
			defer cancel()
			took, err := probe(attempt)
			outcomes <- outcome{took, err}
		}()
	}

	launch()
	launched := 1
	stall := time.NewTimer(timings.stall)
	defer stall.Stop()
	for {
		select {
		case <-reset:
			return 0, 0, errResetRequested
		case <-ctx.Done():
			return 0, 0, ctx.Err()
		case <-stall.C:
			if second && launched == 1 {
				launch()
				launched = 2
			}
		case o := <-outcomes:
			if o.err == nil {
				return o.elapsed, 0, nil
			}
			if failures == 0 {
				err = o.err
			}
			failures++
			if failures == launched {
				return 0, failures, err
			}
		}
	}
}

// maxProbesInFlight is the most probes the loop has outstanding at once, so a
// long probe timeout cannot pile them up.
const maxProbesInFlight = 2

// downDataCheck is how often a link that reads down looks for the user's own
// data, which reads it up at once.
const downDataCheck = time.Second

// silenceProbeFloor is the least time between the end of one probe round and
// the start of a probe the tunnel's silence asks for.
const silenceProbeFloor = 5 * time.Second

// probeBackoff is how far apart the probes of a link are while none has
// answered. The distance grows from the quick interval to the idle one with each
// probe that fails and starts over only when a probe answers: the tunnel's own
// data reads the link up, but says nothing about what the probe's path does, so
// a link that goes up and down again around a probe that never answers is asked
// about no more often than one that stays down.
type probeBackoff struct {
	// wait is the distance after the next probe that starts.
	wait time.Duration
	// notBefore is when the next probe may start, or zero.
	notBefore time.Time
	// failedRounds counts the rounds that failed since a probe last answered.
	failedRounds int
}

func newProbeBackoff(timings livenessTimings) probeBackoff {
	return probeBackoff{wait: timings.quick}
}

// started takes a probe that starts now.
func (b *probeBackoff) started(now time.Time, timings livenessTimings) {
	b.notBefore = now.Add(b.wait)
	b.wait = min(2*b.wait, max(timings.idle, timings.quick))
}

// roundFailed takes a round that ended now without an answer. The first one is
// retried by the usual rules; each after it, with no answer between, waits.
func (b *probeBackoff) roundFailed(now time.Time, timings livenessTimings) {
	b.failedRounds++
	if b.failedRounds >= 2 {
		b.started(now, timings)
	}
}

// answered starts the distances over.
func (b *probeBackoff) answered(timings livenessTimings) {
	*b = newProbeBackoff(timings)
}

// probeUntilAnswered is the probe of a link already read as down: a probe starts
// when backoff allows, which is at once for a link that has not failed before,
// then after the quick interval, then after twice that, and so on up to the idle
// interval, each with its own timeout and never more than maxProbesInFlight at
// once, until one answers or the tunnel's own data arrives, so a link coming
// back is met by a probe that started after it did while one that stays down is
// asked about no more than once an idle interval between resets.
func probeUntilAnswered(ctx context.Context, p livenessParams, backoff *probeBackoff, dataArrived func() bool, force bool, reset <-chan struct{}, resetAt <-chan time.Time) (time.Duration, error) {
	timings := p.timings
	round, cancelRound := context.WithCancel(ctx)
	var running sync.WaitGroup
	defer running.Wait()
	defer cancelRound()
	answers := make(chan time.Duration, maxProbesInFlight)
	ended := make(chan struct{}, maxProbesInFlight)
	inFlight := 0
	launch := func() {
		inFlight++
		running.Add(1)
		go func() {
			defer running.Done()
			attempt, cancel := context.WithTimeout(round, timings.probeTimeout)
			defer cancel()
			if took, err := p.probe(attempt); err == nil {
				select {
				case answers <- took:
				default:
				}
			}
			ended <- struct{}{}
		}()
	}

	wait := max(0, time.Until(backoff.notBefore))
	if force {
		wait = 0
	}
	launchAt := time.NewTimer(wait)
	defer launchAt.Stop()
	launchDue := false
	launchAndSchedule := func() {
		launch()
		launchDue = false
		backoff.started(time.Now(), timings)
		launchAt.Reset(time.Until(backoff.notBefore))
	}
	dataCheck := time.NewTicker(min(timings.quick, downDataCheck))
	defer dataCheck.Stop()
	for {
		select {
		case took := <-answers:
			return took, nil
		case <-reset:
			return 0, errResetRequested
		case <-resetAt:
			if dataArrived() {
				return -1, nil
			}
			return 0, errResetDue
		case <-ended:
			inFlight--
			if launchDue {
				launchAndSchedule()
			}
		case <-launchAt.C:
			if inFlight < maxProbesInFlight {
				launchAndSchedule()
			} else {
				launchDue = true
			}
		case <-dataCheck.C:
			if dataArrived() {
				return -1, nil
			}
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// livenessParams: probe actively fetches through the tunnel; traffic reads the
// byte counters of what the user's own flows send and get back through the
// main exit, with ok false when it cannot. The probe's own bytes are never in
// them, so a probe's failure cannot be undone by its own traffic and its
// teardown cannot read as the tunnel sending.
type livenessParams struct {
	engine  string
	timings livenessTimings
	probe   func(ctx context.Context) (time.Duration, error)
	traffic func() (rx, tx uint64, ok bool)
	reset   func()
	// turns is nil where a server has one address for good.
	turns interface {
		beforeReset(ctx context.Context) // a scheduled one, while the link reads down
		linkUp(proven bool)              // by a probe, not bytes alone
	}
}

// counted is the livenessParams' traffic of counters that can always be read.
func counted(read func() (rx, tx uint64)) func() (rx, tx uint64, ok bool) {
	return func() (uint64, uint64, bool) {
		rx, tx := read()
		return rx, tx, true
	}
}

// startLiveness decides the link's state from the user's own traffic first:
// bytes arriving are proof of life and send no probe. A probe goes out when the
// tunnel has sent and got nothing back for a silence window, when an idle tunnel
// has had no proof for the idle interval, and, until the link reads up and
// settled, after each quick interval. A tunnel that keeps sending with nothing
// coming back is asked about at doubling distances up to the idle interval, and
// a link that reads down at doubling distances from the quick interval to it.
func (s *engineSession) startLiveness(p livenessParams) {
	s.stopLiveness()
	s.resumeLiveness(p)
}

func (s *engineSession) resumeLiveness(p livenessParams) {
	if p.probe == nil {
		return
	}
	if p.timings == (livenessTimings{}) {
		p.timings = defaultLivenessTimings()
	}
	if p.traffic == nil {
		p.traffic = func() (uint64, uint64, bool) { return 0, 0, false }
	}

	quit := make(chan struct{})
	done := make(chan struct{})
	var requests chan struct{}
	if p.reset != nil {
		requests = make(chan struct{}, 1)
	}
	s.loopsMu.Lock()
	s.livenessQuit, s.livenessDone, s.livenessReset = quit, done, requests
	s.loopsMu.Unlock()
	log.Printf("[liveness] started for %s (idle interval %s)", p.engine, p.timings.idle)

	go func() {
		defer close(done)
		// A stop waits for this loop inside its FFI call, which a Flutter host
		// makes on its UI thread: it must not sit out a probe's timeout.
		probes, cancelProbes := context.WithCancel(context.Background())
		defer cancelProbes()
		go func() {
			select {
			case <-quit:
				cancelProbes()
			case <-probes.Done():
			}
		}()
		var tr liveness.Tracker
		rx, tx, _ := p.traffic()
		lastProof := time.Now()
		lastProbeEnd := time.Time{}
		sentSinceProof := false
		backoff := newProbeBackoff(p.timings)
		silenceGap := p.timings.silence
		silenceGapLongest := max(p.timings.idle, p.timings.silence)
		timer := time.NewTimer(0)
		defer timer.Stop()
		retry := time.NewTimer(time.Hour)
		retry.Stop()
		defer retry.Stop()
		var resetAt <-chan time.Time
		var resetDeadline time.Time
		var upSince time.Time
		resetCount := 0
		forceProbe := false
		armRetry := func(wait time.Duration) {
			resetDeadline = time.Now().Add(wait)
			retry.Reset(wait)
			resetAt = retry.C
		}
		resetNow := func(scheduled bool) {
			// Stop closes quit before the session generation moves, and a
			// buffered request can still be the one the select takes.
			select {
			case <-quit:
				return
			default:
			}
			if p.turns != nil && scheduled {
				if p.turns.beforeReset(probes); probes.Err() != nil {
					return
				}
			}
			p.reset()
			forceProbe = true
			timer.Reset(0)
			if scheduled {
				wait := p.timings.idle
				if resetCount < len(downResetDelays) {
					wait = downResetDelays[resetCount]
					resetCount++
				}
				log.Printf("[liveness] reset server connections: the link read down, next in %s", resetWaitText(wait))
				armRetry(wait)
				return
			}
			log.Printf("[liveness] reset server connections: the network beneath changed")
		}
		clearResetSchedule := func() {
			retry.Stop()
			resetAt = nil
			resetDeadline = time.Time{}
			upSince = time.Time{}
			resetCount = 0
		}
		// The schedule follows the state now, not an edge from earlier in the
		// tick: data can read the link up and the probe put it back down.
		// True means this tick already started a reset.
		var settled liveness.State
		settleResetSchedule := func() bool {
			state := tr.State()
			if state != liveness.StateUnknown {
				s.linkState.Store(int32(state))
			}
			if state == liveness.StateUp && settled != liveness.StateUp {
				// The exit IP may (re)appear or change when the link comes up;
				// the round reads the link state stored above.
				s.triggerIPResolve("link-up")
			}
			settled = state
			if p.reset == nil {
				return false
			}
			switch state {
			case liveness.StateDown:
				upSince = time.Time{}
				if resetAt != nil {
					return false
				}
				if !resetDeadline.IsZero() && time.Now().Before(resetDeadline) {
					// Keep the deadline already set; armRetry would start the wait over.
					remain := time.Until(resetDeadline)
					retry.Reset(remain)
					resetAt = retry.C
					return false
				}
				resetNow(true)
				return true
			case liveness.StateUp:
				if resetAt != nil {
					// The deadline stays. While the link is up the wait does not fire.
					retry.Stop()
					resetAt = nil
				}
				if upSince.IsZero() {
					upSince = time.Now()
				}
				if !time.Now().Before(upSince.Add(downResetHold)) {
					clearResetSchedule()
				}
			}
			return false
		}
		for {
			select {
			case <-quit:
				return
			case <-requests:
				resetNow(false)
				settleResetSchedule()
				continue
			case <-timer.C:
			}
			force := forceProbe
			forceProbe = false

			now := time.Now()
			currentRx, currentTx, trafficKnown := p.traffic()
			received := trafficKnown && currentRx != rx
			sentSinceProof = sentSinceProof || (trafficKnown && currentTx != tx)
			rx, tx = currentRx, currentTx

			probeNow, askedBySilence := false, false
			switch {
			case force:
				probeNow = true
			case received:
			case tr.State() != liveness.StateUp || tr.Pending():
				probeNow = true
			case sentSinceProof && now.Sub(lastProof) >= silenceGap && now.Sub(lastProbeEnd) >= silenceProbeFloor:
				probeNow, askedBySilence = true, true
			case now.Sub(lastProof) >= p.timings.idle:
				probeNow = true
			}
			if probeNow && !force && tr.State() != liveness.StateDown && now.Before(backoff.notBefore) {
				probeNow, askedBySilence = false, false
			}

			if received {
				if sentSinceProof {
					// What came back answers what was sent since the last proof.
					silenceGap = p.timings.silence
				}
				lastProof, sentSinceProof = now, false
				if p.turns != nil {
					p.turns.linkUp(false)
				}
				if _, changed := tr.ObserveSuccess(); changed {
					log.Printf("[liveness] %s: internet through tunnel is up (data arriving)", p.engine)
				}
			}
			if probeNow {
				proven := func(elapsed time.Duration) {
					if elapsed >= 0 {
						if p.turns != nil {
							p.turns.linkUp(true)
						}
						s.linkProbeMs.Store(elapsed.Milliseconds())
						backoff.answered(p.timings)
					}
					lastProof, sentSinceProof = time.Now(), false
					if _, changed := tr.ObserveSuccess(); changed {
						if elapsed >= 0 {
							log.Printf("[liveness] %s: internet through tunnel is up (%dms)", p.engine, elapsed.Milliseconds())
						} else {
							log.Printf("[liveness] %s: internet through tunnel is up (data arriving)", p.engine)
						}
						silenceGap = p.timings.silence
					} else if askedBySilence && elapsed >= 0 {
						// The tunnel sent and heard nothing back, and the probe
						// found the link alive: ask again later each time.
						silenceGap = min(2*silenceGap, silenceGapLongest)
					}
				}
				dataArrived := func() bool {
					current, _, known := p.traffic()
					return known && current != rx
				}
				if tr.State() == liveness.StateDown {
					elapsed, err := probeUntilAnswered(probes, p, &backoff, dataArrived, force, requests, resetAt)
					switch err {
					case nil:
						proven(elapsed)
					case errResetRequested, errResetDue:
						resetNow(err == errResetDue)
						settleResetSchedule()
						continue
					default:
						return
					}
				} else {
					// A link whose probes have not answered since they last failed
					// is not asked twice at once: the second is to tell a lost
					// probe from a dead path, and that is settled.
					elapsed, failures, err := probeRound(probes, p.timings, backoff.failedRounds == 0, p.probe, requests)
					switch {
					case err == errResetRequested:
						resetNow(false)
						settleResetSchedule()
						continue
					case probes.Err() != nil:
						return
					case failures == 0:
						proven(elapsed)
					case dataArrived():
						// Data that arrived while the probe waited says the link
						// carries, whatever the probe's own path did.
						backoff.roundFailed(time.Now(), p.timings)
						proven(-1)
					default:
						// Cancelled by the stop, not a link verdict.
						select {
						case <-quit:
							return
						default:
						}
						counted := failures
						if backoff.failedRounds > 0 {
							counted = max(failures, liveness.DefaultDownAfter)
						}
						backoff.roundFailed(time.Now(), p.timings)
						for range counted {
							if _, changed := tr.ObserveFailure(); changed {
								logfmt.Warnf("[liveness] %s: internet through tunnel is DOWN: %v", p.engine, err)
							}
						}
						silenceGap = p.timings.silence
					}
				}
				lastProbeEnd = time.Now()
			}
			if settleResetSchedule() {
				continue
			}
			next := p.timings.silence
			switch {
			case tr.State() == liveness.StateDown:
				next = min(p.timings.quick, downDataCheck)
			case tr.State() != liveness.StateUp || tr.Pending():
				next = p.timings.quick
			}
			if !upSince.IsZero() {
				if remain := time.Until(upSince.Add(downResetHold)); remain < next {
					next = max(remain, 0)
				}
			}
			timer.Reset(next)
		}
	}()
}

func resetWaitText(wait time.Duration) string {
	secs := int(wait / time.Second)
	if secs < 0 {
		secs = 0
	}
	return fmt.Sprintf("%ds", secs)
}

func (x *CoreController) requestServerConnectionReset() {
	s := x.current.Load()
	if s == nil {
		return
	}
	s.loopsMu.Lock()
	defer s.loopsMu.Unlock()
	select {
	case s.livenessReset <- struct{}{}:
	default:
	}
}

// Pointers swap out under the lock, close and wait happen outside it: a
// second concurrent stop must find nil rather than double-close quit.
func (s *engineSession) pauseLiveness() {
	s.loopsMu.Lock()
	quit, done := s.livenessQuit, s.livenessDone
	s.livenessQuit, s.livenessDone, s.livenessReset = nil, nil, nil
	s.loopsMu.Unlock()
	if quit == nil {
		return
	}
	close(quit)
	if done != nil {
		<-done
	}
}

func (s *engineSession) stopLiveness() {
	s.pauseLiveness()
	s.linkState.Store(int32(liveness.StateUnknown))
	s.linkProbeMs.Store(-1)
}

// livenessSnapshot: known=false until the first conclusive observation.
func (s *engineSession) livenessSnapshot() (up bool, probeMs int64, known bool) {
	st := liveness.State(s.linkState.Load())
	if st == liveness.StateUnknown {
		return false, -1, false
	}
	return st == liveness.StateUp, s.linkProbeMs.Load(), true
}

// probeOnce: any HTTP response = end-to-end connectivity, but for one whose body
// stalls until ctx is done, as every page then does.
func probeOnce(ctx context.Context, probeURL string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (time.Duration, error) {
	return probeReading(ctx, probeURL, dial, func(body io.Reader) error {
		_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
		return ctx.Err()
	})
}

// probeHeaders is probeOnce answered by the headers alone.
func probeHeaders(ctx context.Context, probeURL string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (time.Duration, error) {
	return probeReading(ctx, probeURL, dial, func(io.Reader) error { return nil })
}

// Keep-alive off so each probe re-dials.
func probeReading(ctx context.Context, probeURL string, dial func(ctx context.Context, network, addr string) (net.Conn, error), read func(body io.Reader) error) (time.Duration, error) {
	tr := &http.Transport{DialContext: dial, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	// A redirect is an answer. The host it names is not the caller's choice.
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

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
	defer resp.Body.Close()
	return elapsed, read(resp.Body)
}

// probeLookupFirstWait is how long the probe's first name lookup waits before
// it asks again.
const probeLookupFirstWait = 500 * time.Millisecond

// lookupRetransmitting runs lookup again when an attempt gets no answer: a
// lookup sent through a WireGuard or AmneziaWG exit before its handshake is
// done is lost. Each attempt is cut off after its wait, which doubles, and ends
// with the deadline or cancellation of ctx. lookup must send a new query on
// every call; one that joins a query still in flight gains nothing.
func lookupRetransmitting(ctx context.Context, firstWait time.Duration, lookup func(ctx context.Context) ([]netip.Addr, error)) ([]netip.Addr, error) {
	wait := firstWait
	for {
		started := time.Now()
		attempt, cancel := context.WithTimeout(ctx, wait)
		addrs, err := lookup(attempt)
		cancel()
		if err == nil || ctx.Err() != nil {
			return addrs, err
		}
		// A lookup that failed at once still holds its place for the attempt's
		// wait, so a resolver that refuses is not asked in a tight loop.
		pause := time.NewTimer(wait - time.Since(started))
		select {
		case <-pause.C:
		case <-ctx.Done():
			pause.Stop()
			return addrs, err
		}
		wait *= 2
	}
}

// ipv4UntilExitCarriesIPv6 is the dial for a probe whose engine resolves names
// itself and may pick an IPv6 address: until the exit's IPv6 is known to carry,
// a name is dialled at an IPv4 address from resolveIPv4, so a path the IPv6
// verdict has refused or not yet judged never decides the link. resolveIPv4
// asks through the exit, as the outbound's own lookups do. An address literal
// is the caller's own choice and goes as it is.
func (s *engineSession) ipv4UntilExitCarriesIPv6(dial tunnelDialFunc, resolveIPv4 func(ctx context.Context, host string) (netip.Addr, error)) tunnelDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || s.exitIPv6.Load() == exitIPv6Carried {
			return dial(ctx, network, addr)
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return dial(ctx, network, addr)
		}
		ip, err := resolveIPv4(ctx, host)
		if err != nil {
			return nil, err
		}
		return dial(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
	}
}

func tunnelProber(dial tunnelDialFunc, probeURL string) func(ctx context.Context) (time.Duration, error) {
	if probeURL == "" {
		probeURL = defaultLivenessProbeURL
	}
	return func(ctx context.Context) (time.Duration, error) {
		return probeOnce(ctx, probeURL, dial)
	}
}
