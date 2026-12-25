package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// The echo asks Cloudflare's trace by address first: it names the exit's
// country with its address, and an IP-literal URL needs no lookup through the
// exit (Cloudflare's certificate carries both addresses as IP SANs). Only when
// the trace fails in a round does it ask ipify, a plain-IP answer without a
// country: api.ipify.org has only an A record and api6.ipify.org only AAAA, so
// each fetch pins its address family end-to-end even when the exit resolves the
// name.
const (
	traceIPv4EchoURL    = "https://1.1.1.1/cdn-cgi/trace"
	traceIPv6EchoURL    = "https://[2606:4700:4700::1111]/cdn-cgi/trace"
	fallbackIPv4EchoURL = "https://api.ipify.org"
	fallbackIPv6EchoURL = "https://api6.ipify.org"
)

// echoBodyLimit bounds what is read of an echo's answer; the trace is a few
// hundred bytes.
const echoBodyLimit = 2048

// echoSources is the hosts one family's echo asks, in order. An address set in
// the session's options (tests only) is the only host asked.
func echoSources(override, trace, fallback string) []string {
	if override != "" {
		return []string{override}
	}
	return []string{trace, fallback}
}

// echoRoundBudget is how long one echo round may take, a failed lookup's
// retries included.
var echoRoundBudget = 12 * time.Second

type tunnelDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Fixed for one engine session. dial must route through the tunnel.
type ipResolveConfig struct {
	enabled bool
	// urlV4 and urlV6 replace the hosts the echo asks; tests only.
	urlV4  string
	urlV6  string
	skipV6 bool // disableIPv6 requested - don't even try
	// ctx ends with the session; an echo in flight ends with it. Nil is a
	// context that never ends.
	ctx context.Context
	// localNetworksDirect: the private ranges leave the tunnel, so an IPv6 flow
	// to a unique local address never meets the exit.
	localNetworksDirect bool
	dial                tunnelDialFunc
	routing             routing.Profile
	directInterface     string // fixed interface of a bridge, when set
	hasRouting          bool
	processRouting      bool
	answerIsDirect      func(netip.AddrPort) (direct, known bool)
}

func (c ipResolveConfig) context() context.Context {
	if c.ctx == nil {
		return context.Background()
	}
	return c.ctx
}

// IPEvent payload. A missing address always comes with its error ("disabled" or
// the fetch failure).
type externalIPState struct {
	IPv4      string `json:"ipv4,omitempty"`
	IPv6      string `json:"ipv6,omitempty"`
	IPv4Error string `json:"ipv4Error,omitempty"`
	IPv6Error string `json:"ipv6Error,omitempty"`
	// Two upper-case letters (the trace's loc, upper-cased); absent when the host
	// that answered names none.
	IPv4Country string `json:"ipv4Country,omitempty"`
	IPv6Country string `json:"ipv6Country,omitempty"`
	// ipv6VerdictAbsent when the session's exit is judged to carry no IPv6
	// (the decision admitTCPFlow resets on), ipv6VerdictUnknown otherwise.
	IPv6Verdict string `json:"ipv6Verdict"`
}

const (
	ipv6VerdictAbsent  = "absent"
	ipv6VerdictUnknown = "unknown"
)

// Arms only - fetches are kicked by triggerIPResolve on link-up. An engine arms
// before it starts liveness: a link-up that comes first finds nothing armed and
// is dropped, and the session never gets an IPEvent.
func (s *engineSession) configureIPResolve(cfg ipResolveConfig) {
	for _, target := range routing.ProcessRules(cfg.routing) {
		if target == routing.TargetProxy {
			cfg.processRouting = true
			break
		}
	}
	s.ipFetchMu.Lock()
	s.ipGen.Add(1)
	s.ipStateJSON.Store("")
	if s.ipResolveCancel != nil {
		s.ipResolveCancel()
	}
	cfg.ctx, s.ipResolveCancel = context.WithCancel(context.Background())
	s.ipResolve.Store(cfg)
	s.settleExitIPv6Locked(cfg)
	s.ipFetchMu.Unlock()
}

func (s *engineSession) stopIPResolve() {
	s.pauseIPResolve()
	s.ipFetchMu.Lock()
	s.ipStateJSON.Store("")
	s.exitPerConnection.Store(false)
	s.storeExitIPv6Locked(exitIPv6Unknown)
	s.ipFetchMu.Unlock()
}

// abandonedFetchWait is how long a pause waits for the fetches it cancelled. One
// over a server connection that takes nothing more ends only with its outbound,
// which the end of the session closes after the pause. What it brings then is
// of an old generation.
const abandonedFetchWait = time.Second

func (s *engineSession) pauseIPResolve() {
	s.ipFetchMu.Lock()
	s.ipGen.Add(1)
	if s.ipResolveCancel != nil {
		s.ipResolveCancel()
		s.ipResolveCancel = nil
	}
	s.ipResolve.Store(ipResolveConfig{})
	if s.exitIPv6Deadline != nil {
		s.exitIPv6Deadline.Stop()
		s.exitIPv6Deadline = nil
	}
	s.ipFetchMu.Unlock()
	// Outside the lock, which a fetch takes to leave.
	fetchesEnded := make(chan struct{})
	go func() {
		s.ipFetchWG.Wait()
		close(fetchesEnded)
	}()
	select {
	case <-fetchesEnded:
	case <-time.After(abandonedFetchWait):
	}
}

func (s *engineSession) restoreIPResolveState(previous *engineSession) {
	s.ipFetchMu.Lock()
	defer s.ipFetchMu.Unlock()
	if addresses, ok := previous.ipStateJSON.Load().(string); ok {
		s.ipStateJSON.Store(addresses)
	}
	if verdict := previous.exitIPv6.Load(); verdict != exitIPv6Pending {
		s.storeExitIPv6Locked(verdict)
	}
}

func (s *engineSession) currentIPv6Verdict() string {
	if s.exitIPv6.Load() == exitIPv6Absent {
		return ipv6VerdictAbsent
	}
	return ipv6VerdictUnknown
}

// withCurrentIPv6Verdict is a stored event with its verdict read now: the exit
// may have changed since the event was built, and its new judgement is not in.
func (s *engineSession) withCurrentIPv6Verdict(stored string) string {
	var st externalIPState
	if json.Unmarshal([]byte(stored), &st) != nil {
		return stored
	}
	st.IPv6Verdict = s.currentIPv6Verdict()
	b, err := json.Marshal(st)
	if err != nil {
		return stored
	}
	return string(b)
}

// The generation is re-checked under the lock that stops bump it with, so a
// fetch that finished after a stop cannot store or emit a stale address.
func (s *engineSession) setExternalIPState(gen int64, st externalIPState) {
	s.ipFetchMu.Lock()
	stale := s.ipGen.Load() != gen
	st.IPv6Verdict = s.currentIPv6Verdict()
	b, err := json.Marshal(st)
	if err != nil {
		s.ipFetchMu.Unlock()
		return
	}
	msg := string(b)
	prev, _ := s.ipStateJSON.Load().(string)
	if !stale && prev != msg {
		s.ipStateJSON.Store(msg)
	}
	s.ipFetchMu.Unlock()
	if stale || prev == msg {
		return
	}
	s.emit(IPEvent, msg)
}

// A trigger during an in-flight fetch queues exactly one follow-up.
// Each round reads the config and the generation under ipFetchMu, so a stop
// that already landed is not fetched.
func (s *engineSession) triggerIPResolve(reason string) {
	s.ipFetchMu.Lock()
	defer s.ipFetchMu.Unlock()
	if cfg, _ := s.ipResolve.Load().(ipResolveConfig); !cfg.enabled {
		return
	}
	if s.ipFetchBusy {
		s.ipFetchAgain = true
		return
	}
	s.ipFetchBusy = true
	s.ipFetchWG.Add(1)
	log.Printf("[ipresolve] external IP fetch scheduled (%s)", reason)
	go func() {
		defer s.ipFetchWG.Done()
		for config, gen, more := s.nextIPFetch(true); more; config, gen, more = s.nextIPFetch(false) {
			s.echoRoundStarting(gen)
			s.setExternalIPState(gen, fetchExternalIPs(config, s.knownIPv6State(), func(outcome echoV6Outcome) { s.echoFinishedV6(gen, outcome) }))
		}
	}()
}

// nextIPFetch is what the next round of the running fetch goes by: the round
// the goroutine was started for, or one asked for meanwhile. more false ends
// the goroutine.
func (s *engineSession) nextIPFetch(first bool) (config ipResolveConfig, gen int64, more bool) {
	s.ipFetchMu.Lock()
	defer s.ipFetchMu.Unlock()
	config, _ = s.ipResolve.Load().(ipResolveConfig)
	more = config.enabled && (first || s.ipFetchAgain)
	s.ipFetchAgain = false
	s.ipFetchBusy = more
	return config, s.ipGen.Load(), more
}

// answeredV6, when set, is the IPv6 outcome this session already has for its
// exit: it is carried over rather than asked for again. v6Finished is called
// once with how the IPv6 echo ended: at once when it reached its host, and
// when it failed on the way only after the IPv4 echo has ended, since it is the
// IPv4 echo that tells a family without IPv6 from a tunnel that carries
// nothing.
func fetchExternalIPs(cfg ipResolveConfig, answeredV6 *externalIPState, v6Finished func(outcome echoV6Outcome)) externalIPState {
	var st externalIPState
	var wg sync.WaitGroup
	wg.Add(1)
	v4Ended := make(chan struct{})
	var v4ReachedHost bool
	go func() {
		defer wg.Done()
		defer close(v4Ended)
		ip, country, err := fetchIPEchoRetrying(cfg.context(), echoSources(cfg.urlV4, traceIPv4EchoURL, fallbackIPv4EchoURL), cfg.dial, false)
		if err != nil {
			st.IPv4Error = logfmt.Scrub(err.Error())
		} else {
			st.IPv4, st.IPv4Country = ip, country
		}
		v4ReachedHost = reachedHost(err)
	}()
	if cfg.skipV6 {
		st.IPv6Error = "disabled"
	} else if answeredV6 != nil {
		st.IPv6, st.IPv6Error, st.IPv6Country = answeredV6.IPv6, answeredV6.IPv6Error, answeredV6.IPv6Country
	} else {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip, country, err := fetchIPEchoRetrying(cfg.context(), echoSources(cfg.urlV6, traceIPv6EchoURL, fallbackIPv6EchoURL), cfg.dial, true)
			if err != nil {
				st.IPv6Error = logfmt.Scrub(err.Error())
			} else {
				st.IPv6, st.IPv6Country = ip, country
			}
			if v6Finished == nil {
				return
			}
			if reachedHost(err) {
				v6Finished(echoV6Carried)
				return
			}
			if isResolutionFailure(err) {
				v6Finished(echoV6Unresolved)
				return
			}
			<-v4Ended
			if v4ReachedHost {
				v6Finished(echoV6Unreachable)
			} else {
				v6Finished(echoV6Inconclusive)
			}
		}()
	}
	wg.Wait()
	return st
}

// reachedHost reports whether an echo got an answer from its host, whatever the
// answer said.
func reachedHost(err error) bool {
	return err == nil || errors.As(err, new(*echoAnsweredError))
}

// echoAnsweredError is an echo that reached its host and got no address back.
type echoAnsweredError struct{ error }

func (e *echoAnsweredError) Unwrap() error { return e.error }

// echoResolveRetryDelay is the wait before an echo's first retry after its host
// failed to resolve; each retry waits twice as long as the one before.
var echoResolveRetryDelay = time.Second

// resolutionFailureKinds are the engines' own errors for a name that gave no
// address, each registered by the file that links the engine.
var resolutionFailureKinds []func(error) bool

// isResolutionFailure reports whether an echo failed before it had an address
// to dial, so that nothing says whether the exit carries the family.
func isResolutionFailure(err error) bool {
	if errors.As(err, new(*net.DNSError)) {
		return true
	}
	for _, kind := range resolutionFailureKinds {
		if kind(err) {
			return true
		}
	}
	return false
}

// fetchIPEchoRetrying asks a family's echo hosts in order, within one round's
// echoRoundBudget, and stops at the first that answers with an address. A host
// but the last gets half the budget, so a trace that hangs leaves the fallback
// its time. The error of a round that gave no address is the last host's; it
// counts as an answer (reachedHost) when any host answered, and when the last
// host's name did not resolve it is the failure on the way of an earlier host
// whose request left.
func fetchIPEchoRetrying(session context.Context, echoURLs []string, dial tunnelDialFunc, wantV6 bool) (string, string, error) {
	ctx, cancel := context.WithTimeout(session, echoRoundBudget)
	defer cancel()
	var lastErr, failedOnTheWay error
	answered := false
	for i, echoURL := range echoURLs {
		hostCtx := ctx
		if i < len(echoURLs)-1 {
			var cancelHost context.CancelFunc
			hostCtx, cancelHost = context.WithTimeout(ctx, echoRoundBudget/2)
			defer cancelHost()
		}
		ip, country, err := fetchIPEchoHost(hostCtx, echoURL, dial, wantV6)
		if err == nil {
			return ip, country, nil
		}
		lastErr = err
		answered = answered || reachedHost(err)
		if failedOnTheWay == nil && !reachedHost(err) && !isResolutionFailure(err) {
			failedOnTheWay = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	if answered && !reachedHost(lastErr) {
		lastErr = &echoAnsweredError{lastErr}
	} else if failedOnTheWay != nil && isResolutionFailure(lastErr) {
		// A request that left and failed on the way is evidence a later host's
		// failed lookup does not erase.
		lastErr = failedOnTheWay
	}
	return "", "", lastErr
}

// fetchIPEchoHost asks one echo host. An exit without IPv6 answers with a
// failure, and that failure is the answer: the engine's dial tries each address
// the name resolves to, once. A name that gave no address, though, is no answer:
// no request left. mihomo's resolver returns an empty list without an error when
// the A lookup fails and the AAAA one is not in within 100 ms, which the dial
// reports as "no ip address", so a slow or briefly failing lookup shows up this
// way. The lookup is asked again after echoResolveRetryDelay, doubling, until
// ctx ends.
func fetchIPEchoHost(ctx context.Context, echoURL string, dial tunnelDialFunc, wantV6 bool) (string, string, error) {
	delay := echoResolveRetryDelay
	var unresolved error
	for {
		ip, country, err := fetchIPEcho(ctx, echoURL, dial, wantV6)
		if err == nil {
			return ip, country, nil
		}
		if !isResolutionFailure(err) {
			// A lookup that outlasted the round, or the session, is still no answer
			// from the exit.
			if unresolved != nil && ctx.Err() != nil {
				return "", "", unresolved
			}
			return "", "", err
		}
		unresolved = err
		select {
		case <-ctx.Done():
			return "", "", err
		case <-time.After(delay):
		}
		delay *= 2
	}
}

// The answer's family is validated so a mis-set echo URL can't report an
// address of the wrong family. The answer is a trace (key=value lines) or a
// bare address; the country is the trace's, and empty from a bare address.
func fetchIPEcho(ctx context.Context, echoURL string, dial tunnelDialFunc, wantV6 bool) (string, string, error) {
	// RoundTrip returns on cancel without waiting for DialContext, and the
	// Transport dials on a context detached from the request. Pass the request
	// context so a dial that watches it ends with the round. Do not join it:
	// a stop waits for this function, and an engine dial can take seconds to
	// notice the cancel.
	var mu sync.Mutex
	closed := false
	tr := &http.Transport{
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			if closed {
				mu.Unlock()
				return nil, context.Canceled
			}
			mu.Unlock()
			return dial(ctx, network, addr)
		},
		DisableKeepAlives: true,
	}
	defer func() {
		mu.Lock()
		closed = true
		mu.Unlock()
		tr.CloseIdleConnections()
	}()
	client := &http.Client{Transport: tr}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, echoURL, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	// From here the host answered, whatever it says.
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return "", "", &echoAnsweredError{fmt.Errorf("echo status %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, echoBodyLimit))
	if err != nil {
		return "", "", err
	}
	s, country := parseEchoBody(string(body))
	ip := net.ParseIP(s)
	if ip == nil {
		if len(s) > 64 {
			s = s[:64]
		}
		return "", "", &echoAnsweredError{fmt.Errorf("echo returned %q", s)}
	}
	if isV4 := ip.To4() != nil; isV4 == wantV6 {
		return "", "", &echoAnsweredError{fmt.Errorf("echo returned wrong family: %s", ip)}
	}
	return ip.String(), country, nil
}

// parseEchoBody reads the address and the country out of an echo's answer: the
// `ip=` and `loc=` lines of Cloudflare's trace, or the whole trimmed body when
// it has no `ip=` line.
func parseEchoBody(body string) (addr, country string) {
	var loc string
	traced := false
	for _, line := range strings.Split(body, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "ip":
			addr, traced = value, true
		case "loc":
			loc = value
		}
	}
	if !traced {
		return strings.TrimSpace(body), ""
	}
	return addr, countryOfLoc(loc)
}

// countryOfLoc is a trace's `loc` when it is a country: two ASCII letters other
// than `XX` (unknown). `T1` (Tor) is not letters, so it names none.
func countryOfLoc(loc string) string {
	if len(loc) != 2 {
		return ""
	}
	loc = strings.ToUpper(loc)
	for i := 0; i < 2; i++ {
		if loc[i] < 'A' || loc[i] > 'Z' {
			return ""
		}
	}
	if loc == "XX" {
		return ""
	}
	return loc
}
