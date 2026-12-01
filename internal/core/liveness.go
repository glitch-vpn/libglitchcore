package core

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

const (
	defaultLivenessProbeURL = "https://www.gstatic.com/generate_204"
	defaultLivenessInterval = 20 * time.Second
	livenessProbeTimeout    = 8 * time.Second
)

// quickLivenessInterval polls faster while not up, to confirm an outage or
// recovery without waiting the full interval.
var quickLivenessInterval = 5 * time.Second

// livenessParams: probe actively fetches through the tunnel.
type livenessParams struct {
	engine   string
	interval time.Duration
	probe    func(ctx context.Context) (time.Duration, error)
}

func livenessInterval(sec int) time.Duration {
	if sec >= 10 && sec <= 300 {
		return time.Duration(sec) * time.Second
	}
	return defaultLivenessInterval
}

func (x *CoreController) startLiveness(p livenessParams) {
	x.stopLiveness()
	if p.probe == nil {
		return
	}
	if p.interval <= 0 {
		p.interval = defaultLivenessInterval
	}
	x.linkState.Store(int32(liveness.StateUnknown))
	x.linkProbeMs.Store(-1)

	quit := make(chan struct{})
	done := make(chan struct{})
	x.loopsMu.Lock()
	x.livenessQuit, x.livenessDone = quit, done
	x.loopsMu.Unlock()
	log.Printf("[liveness] started for %s (interval %s)", p.engine, p.interval)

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
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-quit:
				return
			case <-timer.C:
			}

			linkRecovered := false
			ctx, cancel := context.WithTimeout(probes, livenessProbeTimeout)
			elapsed, err := p.probe(ctx)
			cancel()
			if err != nil {
				// Cancelled by the stop, not a link verdict.
				select {
				case <-quit:
					return
				default:
				}
				if _, changed := tr.ObserveFailure(); changed {
					logfmt.Warnf("[liveness] %s: internet through tunnel is DOWN: %v", p.engine, err)
				}
			} else {
				x.linkProbeMs.Store(elapsed.Milliseconds())
				if _, changed := tr.ObserveSuccess(); changed {
					log.Printf("[liveness] %s: internet through tunnel is up (%dms)", p.engine, elapsed.Milliseconds())
					linkRecovered = true
				}
			}
			if s := tr.State(); s != liveness.StateUnknown {
				x.linkState.Store(int32(s))
			}
			if linkRecovered {
				// The exit IP may (re)appear or change on recovery; the round
				// reads the link state stored above.
				x.triggerIPResolve("link-up")
			}

			next := p.interval
			if tr.State() != liveness.StateUp {
				next = quickLivenessInterval
			}
			timer.Reset(next)
		}
	}()
}

// Pointers swap out under the lock, close and wait happen outside it: a
// second concurrent stop must find nil rather than double-close quit.
func (x *CoreController) stopLiveness() {
	x.loopsMu.Lock()
	quit, done := x.livenessQuit, x.livenessDone
	x.livenessQuit, x.livenessDone = nil, nil
	x.loopsMu.Unlock()
	if quit == nil {
		return
	}
	close(quit)
	if done != nil {
		<-done
	}
	x.linkState.Store(int32(liveness.StateUnknown))
	x.linkProbeMs.Store(-1)
}

// livenessSnapshot: known=false until the first conclusive observation.
func (x *CoreController) livenessSnapshot() (up bool, probeMs int64, known bool) {
	st := liveness.State(x.linkState.Load())
	if st == liveness.StateUnknown {
		return false, -1, false
	}
	return st == liveness.StateUp, x.linkProbeMs.Load(), true
}

// Any HTTP response = end-to-end connectivity; keep-alive off so each probe re-dials.
func probeOnce(ctx context.Context, probeURL string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (time.Duration, error) {
	tr := &http.Transport{DialContext: dial, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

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
		attempt, cancel := context.WithTimeout(ctx, wait)
		addrs, err := lookup(attempt)
		cancel()
		if err == nil || ctx.Err() != nil {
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
func (x *CoreController) ipv4UntilExitCarriesIPv6(dial tunnelDialFunc, resolveIPv4 func(ctx context.Context, host string) (netip.Addr, error)) tunnelDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || x.exitIPv6.Load() == exitIPv6Carried {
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
