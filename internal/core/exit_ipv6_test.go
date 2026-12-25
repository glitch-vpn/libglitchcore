package core

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
)

func TestAdmitTCPFlow(t *testing.T) {
	cases := []struct {
		name        string
		state       int32
		localDirect bool
		dest        string
		want        tcpVerdict
	}{
		{"nothing to judge, IPv6", exitIPv6Unknown, false, "[2607:f8b0::1]:443", tcpAdmit},
		{"echo pending, IPv6", exitIPv6Pending, false, "[2607:f8b0::1]:443", tcpDrop},
		{"IPv6 exit, IPv6", exitIPv6Carried, false, "[2607:f8b0::1]:443", tcpAdmit},
		{"no IPv6 exit, IPv6", exitIPv6Absent, false, "[2607:f8b0::1]:443", tcpReset},
		{"no IPv6 exit, fake-ip IPv6 of xray", exitIPv6Absent, true, "[fc00::1]:443", tcpReset},
		{"no IPv6 exit, fake-ip IPv6 of mihomo", exitIPv6Absent, true, "[fc00:4000::4]:443", tcpReset},
		{"no IPv6 exit, LAN unique local, local networks direct", exitIPv6Absent, true, "[fd12:3456::1]:443", tcpAdmit},
		{"no IPv6 exit, LAN unique local, local networks tunnelled", exitIPv6Absent, false, "[fd12:3456::1]:443", tcpReset},
		{"echo pending, LAN unique local, local networks direct", exitIPv6Pending, true, "[fd12:3456::1]:443", tcpAdmit},
		{"no IPv6 exit, IPv4", exitIPv6Absent, false, "203.0.113.7:443", tcpAdmit},
		{"no IPv6 exit, mapped IPv4", exitIPv6Absent, false, "[::ffff:203.0.113.7]:443", tcpAdmit},
		{"no IPv6 exit, link-local", exitIPv6Absent, false, "[fe80::1]:443", tcpAdmit},
		{"no IPv6 exit, multicast", exitIPv6Absent, false, "[ff02::1]:443", tcpAdmit},
	}
	for _, c := range cases {
		s := newTestSession()
		s.ipResolve.Store(ipResolveConfig{enabled: true, localNetworksDirect: c.localDirect})
		s.exitIPv6.Store(c.state)
		if got := s.admitTCPFlow(netip.MustParseAddrPort(c.dest)); got != c.want {
			t.Errorf("%s: verdict = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestEchoFinishedV6(t *testing.T) {
	cases := []struct {
		name       string
		outcome    echoV6Outcome
		linkUp     bool
		perConn    bool
		staleRound bool
		from       int32
		want       int32
	}{
		{"answered", echoV6Carried, true, false, false, exitIPv6Pending, exitIPv6Carried},
		{"answered with the link not yet up", echoV6Carried, false, false, false, exitIPv6Pending, exitIPv6Carried},
		{"failed on the way, IPv4 got through, link up", echoV6Unreachable, true, false, false, exitIPv6Pending, exitIPv6Absent},
		{"failed on the way, IPv4 got through, link not up", echoV6Unreachable, false, false, false, exitIPv6Pending, exitIPv6Pending},
		{"both failed on the way, link up", echoV6Inconclusive, true, false, false, exitIPv6Pending, exitIPv6Unknown},
		{"both failed on the way, link not up", echoV6Inconclusive, false, false, false, exitIPv6Pending, exitIPv6Pending},
		{"name never resolved, link up", echoV6Unresolved, true, false, false, exitIPv6Pending, exitIPv6Unknown},
		{"name never resolved, link not up", echoV6Unresolved, false, false, false, exitIPv6Pending, exitIPv6Pending},
		{"both failed on the way, after the wait ended", echoV6Inconclusive, true, false, false, exitIPv6Unknown, exitIPv6Unknown},
		{"answered after the wait ended", echoV6Carried, true, false, false, exitIPv6Unknown, exitIPv6Carried},
		{"servers picked per connection", echoV6Unreachable, true, true, false, exitIPv6Pending, exitIPv6Pending},
		{"round of an earlier exit", echoV6Unreachable, true, false, true, exitIPv6Pending, exitIPv6Pending},
	}
	for _, c := range cases {
		s := newTestSession()
		s.exitIPv6.Store(c.from)
		s.exitPerConnection.Store(c.perConn)
		if c.linkUp {
			s.linkState.Store(int32(liveness.StateUp))
		}
		gen := s.ipGen.Load()
		if c.staleRound {
			s.ipGen.Add(1)
		}
		s.echoFinishedV6(gen, c.outcome)
		if got := s.exitIPv6.Load(); got != c.want {
			t.Errorf("%s: state = %d, want %d", c.name, got, c.want)
		}
	}
}

// An echo that reached api6.ipify.org and got a status back shows an exit that
// carries IPv6; one that failed on the way shows one that does not only when
// the round's IPv4 echo got through.
func TestFetchExternalIPs_ReportsHowTheIPv6EchoEnded(t *testing.T) {
	status := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(status.Close)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "api6.example:443" || addr == "api4.example:443" {
			return nil, errors.New("dial tcp: connect: network is unreachable")
		}
		return directTestDial(ctx, network, addr)
	}
	for _, c := range []struct {
		name  string
		urlV4 string
		urlV6 string
		want  echoV6Outcome
	}{
		{"503", status.URL, status.URL, echoV6Carried},
		{"IPv6 unreachable, IPv4 answered", status.URL, "https://api6.example", echoV6Unreachable},
		{"both unreachable", "https://api4.example", "https://api6.example", echoV6Inconclusive},
	} {
		got := make(chan echoV6Outcome, 1)
		fetchExternalIPs(ipResolveConfig{enabled: true, urlV4: c.urlV4, urlV6: c.urlV6, dial: dial}, nil,
			func(outcome echoV6Outcome) { got <- outcome })
		if outcome := <-got; outcome != c.want {
			t.Errorf("%s: outcome = %d, want %d", c.name, outcome, c.want)
		}
	}
}

// An exit with no IPv6 answers the IPv6 echo with "network is unreachable", as
// the engine's dial reports it; a retry loop would dial each family twice.
func TestFetchExternalIPs_OneDialPerFamilyThroughAnExitWithoutIPv6(t *testing.T) {
	var mu sync.Mutex
	dialed := map[string]int{}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed[addr]++
		mu.Unlock()
		if addr == "api6.example:443" {
			return nil, errors.New("dial tcp [2607:f8b0::1]:443: connect: network is unreachable")
		}
		return nil, errors.New("v4 is not under test")
	}
	st := fetchExternalIPs(ipResolveConfig{
		enabled: true, urlV4: "https://api4.example", urlV6: "https://api6.example", dial: dial,
	}, nil, nil)
	if st.IPv6 != "" || st.IPv6Error == "" {
		t.Fatalf("IPv6 = %+v", st)
	}
	mu.Lock()
	defer mu.Unlock()
	if dialed["api6.example:443"] != 1 || dialed["api4.example:443"] != 1 {
		t.Fatalf("dials = %v, want one per family", dialed)
	}
}

// exitSession is a session armed the way an engine start arms it, over an
// exit whose IPv6 echo fails with "network is unreachable" and whose IPv4 echo
// answers after v4Delay.
type exitSession struct {
	session *engineSession
	events  func() []string
	v6Dials atomic.Int32
	v4Dials atomic.Int32
	v4Delay time.Duration
	// v4Err, when set, is what the IPv4 echo's dial fails with.
	v4Err error
	// beforeV6Fails, when set, holds the nth IPv6 echo dial before it fails.
	beforeV6Fails func(ctx context.Context, call int32)
	// v6Err, when set, is what every IPv6 echo dial fails with; v6ErrFirst, what
	// the first one does.
	v6Err, v6ErrFirst error
}

func newExitSession(t *testing.T, v4Delay time.Duration, selection *serverinfo.Selection) *exitSession {
	t.Helper()
	s := &exitSession{session: newTestSession(), v4Delay: v4Delay}
	s.events = collectEvents(t, IPEvent)
	srv4 := echoServer(t, "203.0.113.7")
	if selection != nil {
		s.session.setServerSelection(selection)
	}
	s.session.linkState.Store(int32(liveness.StateUp))
	s.session.configureIPResolve(ipResolveConfig{
		enabled: true, urlV4: srv4.URL, urlV6: "https://api6.example",
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "api6.example:443" {
				call := s.v6Dials.Add(1)
				if s.beforeV6Fails != nil {
					s.beforeV6Fails(ctx, call)
				}
				if s.v6Err != nil {
					return nil, s.v6Err
				}
				if s.v6ErrFirst != nil && call == 1 {
					return nil, s.v6ErrFirst
				}
				return nil, errors.New("dial tcp [2607:f8b0::1]:443: connect: network is unreachable")
			}
			s.v4Dials.Add(1)
			if s.v4Delay > 0 {
				timer := time.NewTimer(s.v4Delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				case <-timer.C:
				}
			}
			if s.v4Err != nil {
				return nil, s.v4Err
			}
			return directTestDial(ctx, network, addr)
		},
	})
	t.Cleanup(s.session.stopIPResolve)
	return s
}

// holdUntil waits until the test releases ch, or the session context ends, so a
// stop is not stuck behind a dial the test is holding.
func holdUntil(ctx context.Context, ch <-chan struct{}) {
	select {
	case <-ch:
	case <-ctx.Done():
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !ok() {
		t.Fatalf("timed out waiting for %s", what)
	}
}

func selectionOn(strategy string, total, picked int) *serverinfo.Selection {
	sel := &serverinfo.Selection{Engine: "mihomo", Strategy: strategy, Total: total}
	for i := 0; i < total; i++ {
		sel.Servers = append(sel.Servers, serverinfo.Server{Index: i, Host: "198.51.100." + strconv.Itoa(i+1), Port: 443, Protocol: "awg"})
	}
	if picked >= 0 {
		server := sel.Servers[picked]
		sel.Selected = &server
	}
	return sel
}

func TestTriggerIPResolve_AsksForIPv6OncePerExit(t *testing.T) {
	s := newExitSession(t, 0, selectionOn("", 1, 0))
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state before the echo = %d, want pending", got)
	}

	s.session.triggerIPResolve("link-up")
	waitFor(t, "the IPEvent", func() bool { return len(s.events()) == 1 })
	if got := s.session.exitIPv6.Load(); got != exitIPv6Absent {
		t.Fatalf("state after the echo = %d, want absent", got)
	}

	s.session.triggerIPResolve("link-up")
	waitFor(t, "the second round's IPv4 echo", func() bool { return s.v4Dials.Load() == 2 })
	time.Sleep(200 * time.Millisecond)
	if n := s.v6Dials.Load(); n != 1 {
		t.Fatalf("IPv6 echo dials after a second round = %d, want 1", n)
	}
}

// A server change while an echo round is in flight must not leave the round's
// answer, which is the old exit's, standing for the new one.
func TestSetServerSelection_ADifferentServerMidRoundAsksIPv6Again(t *testing.T) {
	s := newExitSession(t, 800*time.Millisecond, selectionOn("url-test", 2, 0))
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the old exit's IPv6 answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })

	s.session.setServerSelection(selectionOn("url-test", 2, 1))
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state right after the switch = %d, want pending", got)
	}
	waitFor(t, "the new exit's IPv6 echo", func() bool { return s.v6Dials.Load() == 2 })
	waitFor(t, "the new exit's answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
}

// The IPv6 echo of the old exit may still be in flight when the server changes;
// its failure says nothing about the new exit.
func TestSetServerSelection_AnIPv6EchoOfTheOldServerDoesNotJudgeTheNewOne(t *testing.T) {
	s := newExitSession(t, 0, selectionOn("url-test", 2, 0))
	release := [3]chan struct{}{nil, make(chan struct{}), make(chan struct{})}
	s.beforeV6Fails = func(ctx context.Context, call int32) { holdUntil(ctx, release[call]) }
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the old exit's IPv6 echo", func() bool { return s.v6Dials.Load() == 1 })

	s.session.setServerSelection(selectionOn("url-test", 2, 1))
	close(release[1])
	waitFor(t, "the new exit's IPv6 echo", func() bool { return s.v6Dials.Load() == 2 })
	time.Sleep(100 * time.Millisecond)
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state while only the old exit's echo has failed = %d, want pending", got)
	}
	close(release[2])
	waitFor(t, "the new exit's answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
}

// A group's first echo may go through a server its health check has not
// confirmed (mihomo's url-test starts on its first proxy, xray's balancer on its
// fallback), so the server the group then names is a new exit.
func TestSetServerSelection_TheFirstServerAGroupNamesAsksIPv6Again(t *testing.T) {
	s := newExitSession(t, 0, selectionOn("url-test", 2, -1))
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the first IPv6 answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
	waitFor(t, "the IPEvent", func() bool { return len(s.events()) == 1 })

	// The echo for the named server starts inside setServerSelection, so it can
	// answer before the state is read. Hold that dial until the read.
	release := make(chan struct{})
	var once sync.Once
	releaseEcho := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseEcho)
	s.beforeV6Fails = func(ctx context.Context, call int32) {
		if call >= 2 {
			holdUntil(ctx, release)
		}
	}
	s.session.setServerSelection(selectionOn("url-test", 2, 0))
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state right after the group named its server = %d, want pending", got)
	}
	releaseEcho()
	waitFor(t, "the named server's IPv6 echo", func() bool { return s.v6Dials.Load() == 2 })
	waitFor(t, "the named server's answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
	time.Sleep(200 * time.Millisecond)
	if n := s.v6Dials.Load(); n != 2 {
		t.Fatalf("IPv6 echo dials = %d, want 2", n)
	}
}

// Naming a server of a one-server session is not a change of exit.
func TestSetServerSelection_TheSameServerNamedAgainKeepsTheAnswer(t *testing.T) {
	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the IPv6 answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
	s.session.noteExitSelection(mustJSON(t, selectionOn("", 1, 0)), selectionOn("", 1, 0))
	if got := s.session.exitIPv6.Load(); got != exitIPv6Absent {
		t.Fatalf("state = %d, want absent", got)
	}
}

func mustJSON(t *testing.T, sel *serverinfo.Selection) string {
	t.Helper()
	msg, err := sel.JSON()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// While the link is not up the exit's IPv6 echo that fails says nothing, and
// the answer is left to the round the link's recovery starts: until then IPv6
// is not admitted.
func TestEchoRound_AnIPv6FailureWhileTheLinkIsNotUpLeavesThePending(t *testing.T) {
	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.session.linkState.Store(int32(liveness.StateUnknown))
	s.session.triggerIPResolve("server-change")
	waitFor(t, "the IPEvent", func() bool { return len(s.events()) == 1 })
	time.Sleep(100 * time.Millisecond)
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state = %d, want pending", got)
	}
	if v := s.session.admitTCPFlow(netip.MustParseAddrPort("[2607:f8b0::1]:443")); v != tcpDrop {
		t.Fatalf("verdict = %d, want drop", v)
	}

	s.session.linkState.Store(int32(liveness.StateUp))
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
}

// Both families reset: the tunnel carries nothing, which says nothing about
// IPv6, so no IPv6 flow is refused.
func TestEchoRound_BothFamiliesFailingIsNotAnExitWithoutIPv6(t *testing.T) {
	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.v4Err = errors.New("dial tcp 203.0.113.7:443: connect: connection reset by peer")
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the IPEvent", func() bool { return len(s.events()) == 1 })
	waitFor(t, "the end of the wait", func() bool { return s.session.exitIPv6.Load() == exitIPv6Unknown })
	if v := s.session.admitTCPFlow(netip.MustParseAddrPort("[2607:f8b0::1]:443")); v != tcpAdmit {
		t.Fatalf("verdict = %d, want admit", v)
	}
}

// No IPv6 is recorded when the round's IPv4 echo has reached its host, so the
// IPv6 failure that came first is held until then.
func TestEchoRound_NoIPv6IsRecordedOnceTheIPv4EchoGotThrough(t *testing.T) {
	s := newExitSession(t, 400*time.Millisecond, selectionOn("", 1, 0))
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the IPv6 echo's failure", func() bool { return s.v6Dials.Load() == 1 })
	time.Sleep(100 * time.Millisecond)
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state while the IPv4 echo is out = %d, want pending", got)
	}
	waitFor(t, "the answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
}

// A link that never reports up leaves no echo to run; the wait has its own end.
func TestExitIPv6_PendingEndsAtItsDeadline(t *testing.T) {
	prev := exitIPv6LinkWait
	exitIPv6LinkWait = 50 * time.Millisecond
	t.Cleanup(func() { exitIPv6LinkWait = prev })

	s := newExitSession(t, 0, selectionOn("", 1, 0))
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state before the deadline = %d, want pending", got)
	}
	if v := s.session.admitTCPFlow(netip.MustParseAddrPort("[2607:f8b0::1]:443")); v != tcpDrop {
		t.Fatalf("verdict while pending = %d, want drop", v)
	}
	waitFor(t, "the deadline", func() bool { return s.session.exitIPv6.Load() == exitIPv6Unknown })
	if v := s.session.admitTCPFlow(netip.MustParseAddrPort("[2607:f8b0::1]:443")); v != tcpAdmit {
		t.Fatalf("verdict after the deadline = %d, want admit", v)
	}
}

// A deadline armed for an exit that has since answered, or been replaced, must
// not undo the answer.
func TestExitIPv6_TheDeadlineOfAnEarlierWaitLeavesALaterStateAlone(t *testing.T) {
	prev := exitIPv6LinkWait
	exitIPv6LinkWait = 100 * time.Millisecond
	t.Cleanup(func() { exitIPv6LinkWait = prev })

	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the IPv6 answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
	time.Sleep(250 * time.Millisecond)
	if got := s.session.exitIPv6.Load(); got != exitIPv6Absent {
		t.Fatalf("state after the first wait's deadline = %d, want absent", got)
	}
}

// A link that is down has no echo to come through it, and IPv4 does not work
// either, so IPv6 stays unadmitted: only the wait's own bound ends it.
func TestExitIPv6_PendingSurvivesTheLinkBeingLost(t *testing.T) {
	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.session.startLiveness(livenessParams{
		engine:  "test",
		timings: livenessTimingsQuickAt(10 * time.Millisecond),
		probe: func(context.Context) (time.Duration, error) {
			return 0, errors.New("probe address unreachable")
		},
	})
	t.Cleanup(s.session.stopLiveness)
	waitFor(t, "the link to be reported down", func() bool { return s.session.linkState.Load() == int32(liveness.StateDown) })
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state after the link was lost = %d, want pending", got)
	}
}

// The first echo waits for the link, and a tunnel with a slow handshake brings
// it up long after the start: the wait is not measured from the start.
func TestExitIPv6_TheLinkComingUpAfterTheEchoWindowStillFindsItPending(t *testing.T) {
	prev := exitIPv6PendingTimeout
	exitIPv6PendingTimeout = 100 * time.Millisecond
	t.Cleanup(func() { exitIPv6PendingTimeout = prev })

	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.session.linkState.Store(int32(liveness.StateUnknown))
	time.Sleep(3 * exitIPv6PendingTimeout)
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state after a start-to-link gap longer than the echo window = %d, want pending", got)
	}
	if v := s.session.admitTCPFlow(netip.MustParseAddrPort("[2607:f8b0::1]:443")); v != tcpDrop {
		t.Fatalf("verdict = %d, want drop", v)
	}

	s.session.linkState.Store(int32(liveness.StateUp))
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
}

// Once the echo can run, it has one window to answer in; a round that starts
// before the link is up does not start that clock.
func TestExitIPv6_TheWaitEndsOneWindowAfterTheEchoFirstRuns(t *testing.T) {
	prev := exitIPv6PendingTimeout
	exitIPv6PendingTimeout = 100 * time.Millisecond
	t.Cleanup(func() { exitIPv6PendingTimeout = prev })

	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.session.linkState.Store(int32(liveness.StateUnknown))
	s.session.echoRoundStarting(s.session.ipGen.Load())
	time.Sleep(3 * exitIPv6PendingTimeout)
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state after a round that began before the link = %d, want pending", got)
	}

	s.session.linkState.Store(int32(liveness.StateUp))
	s.session.echoRoundStarting(s.session.ipGen.Load())
	waitFor(t, "the end of the wait", func() bool { return s.session.exitIPv6.Load() == exitIPv6Unknown })
}

// An echo whose host does not resolve has sent nothing, so it says nothing of
// the exit: IPv6 is held back while the lookup is asked again, and the answer
// that follows is the exit's.
func TestEchoRound_AHostThatDoesNotResolveIsAskedAgainAndHeldPending(t *testing.T) {
	prev := echoResolveRetryDelay
	echoResolveRetryDelay = 20 * time.Millisecond
	t.Cleanup(func() { echoResolveRetryDelay = prev })

	srv6 := echoServer(t, "2607:f8b0::1")
	s := newTestSession()
	events := collectEvents(t, IPEvent)
	var v6Dials atomic.Int32
	release := make(chan struct{})
	s.linkState.Store(int32(liveness.StateUp))
	s.configureIPResolve(ipResolveConfig{
		enabled: true, urlV4: echoServer(t, "203.0.113.7").URL, urlV6: "http://api6.example",
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "api6.example:80" {
				return directTestDial(ctx, network, addr)
			}
			if v6Dials.Add(1) < 3 {
				return nil, &net.DNSError{Err: "no such host", Name: "api6.example", IsNotFound: true}
			}
			holdUntil(ctx, release)
			return directTestDial(ctx, network, srv6.Listener.Addr().String())
		},
	})
	t.Cleanup(s.stopIPResolve)

	s.triggerIPResolve("link-up")
	waitFor(t, "the third lookup", func() bool { return v6Dials.Load() == 3 })
	if got := s.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state while the lookup is asked again = %d, want pending", got)
	}
	if v := s.admitTCPFlow(netip.MustParseAddrPort("[2607:f8b0::1]:443")); v != tcpDrop {
		t.Fatalf("verdict = %d, want drop", v)
	}
	close(release)
	waitFor(t, "the answer", func() bool { return s.exitIPv6.Load() == exitIPv6Carried })
	waitFor(t, "the IPEvent", func() bool { return len(events()) >= 1 })
}

// A host that never resolves within the round ends the wait without a guess:
// the exit is not marked as one without IPv6, and the lookups stay few.
func TestEchoRound_AHostThatNeverResolvesLeavesTheExitUnknown(t *testing.T) {
	prevDelay, prevBudget := echoResolveRetryDelay, echoRoundBudget
	echoResolveRetryDelay, echoRoundBudget = 10*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { echoResolveRetryDelay, echoRoundBudget = prevDelay, prevBudget })

	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.v6Err = &net.DNSError{Err: "no such host", Name: "api6.example", IsNotFound: true}
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the end of the wait", func() bool { return s.session.exitIPv6.Load() == exitIPv6Unknown })
	if n := s.v6Dials.Load(); n < 2 || n > 8 {
		t.Fatalf("lookups = %d, want a few retries", n)
	}
	waitFor(t, "the IPEvent", func() bool { return len(s.events()) == 1 })
}

// An echo that fails to resolve at first and then reaches an exit without IPv6
// is told apart from one that never resolved: this one is "absent".
func TestEchoRound_ATransportFailureAfterAResolutionFailureIsAbsent(t *testing.T) {
	prev := echoResolveRetryDelay
	echoResolveRetryDelay = 10 * time.Millisecond
	t.Cleanup(func() { echoResolveRetryDelay = prev })

	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.v6ErrFirst = &net.DNSError{Err: "no such host", Name: "api6.example", IsNotFound: true}
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
	if n := s.v6Dials.Load(); n != 2 {
		t.Fatalf("dials = %d, want the failed lookup and one dial", n)
	}
}

// Groups that pick a server for each connection have no exit an echo speaks for.
func TestSetServerSelection_AGroupPickingPerConnectionIsNeverJudged(t *testing.T) {
	for _, strategy := range []string{"load-balance", "load-balance-hash", "random", "roundrobin"} {
		s := newExitSession(t, 0, selectionOn(strategy, 3, -1))
		if got := s.session.exitIPv6.Load(); got != exitIPv6Unknown {
			t.Fatalf("%s: state before the echo = %d, want unknown", strategy, got)
		}
		s.session.triggerIPResolve("link-up")
		waitFor(t, "the IPEvent", func() bool { return len(s.events()) == 1 })
		if got := s.session.exitIPv6.Load(); got != exitIPv6Unknown {
			t.Errorf("%s: state after the echo = %d, want unknown", strategy, got)
		}
		if v := s.session.admitTCPFlow(netip.MustParseAddrPort("[2607:f8b0::1]:443")); v != tcpAdmit {
			t.Errorf("%s: verdict = %d, want admit", strategy, v)
		}
		s.session.stopIPResolve()
	}
}

func TestStopIPResolve_ForgetsTheExit(t *testing.T) {
	s := newExitSession(t, 0, selectionOn("", 1, 0))
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the IPv6 answer", func() bool { return s.session.exitIPv6.Load() == exitIPv6Absent })
	s.session.stopIPResolve()
	if got := s.session.exitIPv6.Load(); got != exitIPv6Unknown {
		t.Fatalf("state after a stop = %d, want unknown", got)
	}
}

var testDestination = netip.MustParseAddr("2607:f8b0::1")

const (
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagACK = 0x10
)

// synPacket is an IPv6 TCP SYN from the TUN's client to destination.
func synPacket(destination netip.Addr) []byte {
	const tcpLength = 20
	source := netip.MustParseAddr("fdfe:dcba:9876::2")
	packet := make([]byte, 40+tcpLength)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:], tcpLength)
	packet[6], packet[7] = 6, 64
	copy(packet[8:], source.AsSlice())
	copy(packet[24:], destination.AsSlice())
	segment := packet[40:]
	binary.BigEndian.PutUint16(segment[0:], 40000)
	binary.BigEndian.PutUint16(segment[2:], 443)
	binary.BigEndian.PutUint32(segment[4:], 1000)
	segment[12] = 5 << 4
	segment[13] = tcpFlagSYN
	binary.BigEndian.PutUint16(segment[14:], 65535)
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	add(packet[8:40])
	sum += tcpLength + 6
	add(segment)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(segment[16:], ^uint16(sum))
	return packet
}

// synSession is a TUN stack on a test link: send injects the client's SYN and
// answer reads the TCP flags of the stack's reply, false when it sent none.
type synSession struct {
	send   func()
	answer func(wait time.Duration) (flags byte, answered bool)
}

// replyFlags is the TCP flags byte of a stack's IPv6 reply.
func replyFlags(t *testing.T, reply []byte) byte {
	t.Helper()
	if len(reply) < 54 {
		t.Fatalf("reply is %d bytes", len(reply))
	}
	return reply[40+13]
}

// checkStackJudgesByExit runs a TUN stack over an exit that has no IPv6, one
// that has it, and one that has yet to say. open builds the stack with the
// admission its production wiring gives it, for the session it is handed.
func checkStackJudgesByExit(t *testing.T, open func(t *testing.T, s *engineSession) synSession) {
	t.Helper()
	armed := func(state int32) *engineSession {
		s := newTestSession()
		s.exitIPv6.Store(state)
		return s
	}

	noIPv6 := open(t, armed(exitIPv6Absent))
	noIPv6.send()
	if flags, answered := noIPv6.answer(time.Second); !answered || flags&tcpFlagRST == 0 || flags&tcpFlagSYN != 0 {
		t.Errorf("an exit without IPv6: flags %#x (answered %v), want a reset and no SYN-ACK", flags, answered)
	}

	withIPv6 := open(t, armed(exitIPv6Carried))
	withIPv6.send()
	if flags, answered := withIPv6.answer(time.Second); !answered || flags&tcpFlagSYN == 0 || flags&tcpFlagACK == 0 {
		t.Errorf("an exit with IPv6: flags %#x (answered %v), want SYN+ACK", flags, answered)
	}

	pendingExit := armed(exitIPv6Pending)
	pending := open(t, pendingExit)
	pending.send()
	if flags, answered := pending.answer(300 * time.Millisecond); answered {
		t.Fatalf("before the echo answers: the SYN was answered with flags %#x, want silence", flags)
	}
	pendingExit.exitIPv6.Store(exitIPv6Carried)
	pending.send() // the client's retransmission
	if flags, answered := pending.answer(time.Second); !answered || flags&tcpFlagSYN == 0 || flags&tcpFlagACK == 0 {
		t.Errorf("the retransmitted SYN once the exit has IPv6: flags %#x (answered %v), want SYN+ACK", flags, answered)
	}
}

// A round begun before the link was up can end after it with both echoes failed,
// and the round the link's coming up queued behind it must not run with IPv6
// admitted: it is pending again for that round.
func TestExitIPv6_TheLinkUpRoundQueuedBehindAnEarlyOneHoldsIPv6Pending(t *testing.T) {
	srv4 := echoServer(t, "203.0.113.7")
	s := newTestSession()
	_ = collectEvents(t, IPEvent)
	release, release2 := make(chan struct{}), make(chan struct{})
	var v4Calls, v6Calls atomic.Int32
	s.linkState.Store(int32(liveness.StateUnknown))
	s.configureIPResolve(ipResolveConfig{
		enabled: true, urlV4: srv4.URL, urlV6: "https://api6.example",
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "api6.example:443" {
				if v6Calls.Add(1) == 1 {
					holdUntil(ctx, release)
					return nil, errors.New("dial tcp: i/o timeout")
				}
				return nil, errors.New("dial tcp [2607:f8b0::1]:443: connect: network is unreachable")
			}
			if v4Calls.Add(1) == 1 {
				holdUntil(ctx, release)
				return nil, errors.New("dial tcp: i/o timeout")
			}
			holdUntil(ctx, release2)
			return directTestDial(ctx, network, addr)
		},
	})
	t.Cleanup(s.stopIPResolve)
	t.Cleanup(func() { close(release2) })
	v6 := netip.MustParseAddrPort("[2607:f8b0::1]:443")

	s.triggerIPResolve("server-change")
	waitFor(t, "the early round", func() bool { return v4Calls.Load() == 1 && v6Calls.Load() == 1 })
	s.linkState.Store(int32(liveness.StateUp))
	s.triggerIPResolve("link-up")
	close(release)
	waitFor(t, "the link-up round", func() bool { return v4Calls.Load() == 2 && v6Calls.Load() == 2 })
	time.Sleep(50 * time.Millisecond)
	if got := s.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state while the link-up round runs = %d, want pending", got)
	}
	if v := s.admitTCPFlow(v6); v != tcpDrop {
		t.Fatalf("verdict while the link-up round runs = %d, want drop", v)
	}
}

// A wait that ran out left the exit unknown; the next round that can ask IPv6
// holds it pending again until its own answer.
func TestExitIPv6_ARoundAfterAWaitThatRanOutHoldsIPv6PendingAgain(t *testing.T) {
	s := newExitSession(t, 0, selectionOn("", 1, 0))
	release := make(chan struct{})
	s.beforeV6Fails = func(ctx context.Context, _ int32) { holdUntil(ctx, release) }
	t.Cleanup(func() { close(release) })
	s.session.storeExitIPv6Locked(exitIPv6Unknown)
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the IPv6 echo", func() bool { return s.v6Dials.Load() == 1 })
	if got := s.session.exitIPv6.Load(); got != exitIPv6Pending {
		t.Fatalf("state while the round runs = %d, want pending", got)
	}
}

// The wait a round gets is measured from the round's start, through the path an
// engine takes: a round whose echo never answers still ends the wait.
func TestExitIPv6_ARunningRoundBoundsTheWaitFromItsStart(t *testing.T) {
	prevWindow, prevBudget := exitIPv6PendingTimeout, echoRoundBudget
	exitIPv6PendingTimeout, echoRoundBudget = 100*time.Millisecond, time.Minute
	t.Cleanup(func() { exitIPv6PendingTimeout, echoRoundBudget = prevWindow, prevBudget })

	s := newExitSession(t, 0, selectionOn("", 1, 0))
	release := make(chan struct{})
	s.beforeV6Fails = func(ctx context.Context, _ int32) { holdUntil(ctx, release) }
	t.Cleanup(func() { close(release) })
	s.session.triggerIPResolve("link-up")
	waitFor(t, "the IPv6 echo", func() bool { return s.v6Dials.Load() == 1 })
	time.Sleep(3 * exitIPv6PendingTimeout)
	if got := s.session.exitIPv6.Load(); got != exitIPv6Unknown {
		t.Fatalf("state a window after the round began = %d, want unknown", got)
	}
}

// writerFunc lets a test watch the standard logger.
type writerFunc func([]byte)

func (w writerFunc) Write(p []byte) (int, error) { w(p); return len(p), nil }

// The link-up round reads the link state, so the loop stores it before it starts
// that round.
func TestStartLiveness_TheLinkIsUpWhenTheLinkUpRoundIsStarted(t *testing.T) {
	s := newTestSession()
	stateAtStart := make(chan int32, 1)
	prev := log.Writer()
	log.SetOutput(writerFunc(func(p []byte) {
		if strings.Contains(string(p), "external IP fetch scheduled (link-up)") {
			select {
			case stateAtStart <- s.linkState.Load():
			default:
			}
		}
	}))
	t.Cleanup(func() { log.SetOutput(prev) })
	s.configureIPResolve(ipResolveConfig{enabled: true, skipV6: true, urlV4: echoServer(t, "203.0.113.7").URL, dial: directTestDial})
	t.Cleanup(s.stopIPResolve)
	s.startLiveness(livenessParams{
		engine: "test", timings: livenessTimingsQuickAt(time.Hour),
		probe: func(context.Context) (time.Duration, error) { return time.Millisecond, nil },
	})
	t.Cleanup(s.stopLiveness)
	select {
	case got := <-stateAtStart:
		if got != int32(liveness.StateUp) {
			t.Fatalf("link state when the round was started = %d, want up", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no link-up round")
	}
}

// A reconnect's first round must not queue behind the round of the session that
// ended.
func TestStopIPResolve_TheNextSessionsFirstRoundDoesNotQueueBehindTheOldOne(t *testing.T) {
	s := newTestSession()
	s.linkState.Store(int32(liveness.StateUp))
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	left := make(chan struct{})
	var oldDials, newDials atomic.Int32
	s.configureIPResolve(ipResolveConfig{enabled: true, skipV6: true, urlV4: "http://old.example",
		dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			oldDials.Add(1)
			holdUntil(ctx, block)
			close(left)
			return nil, errors.New("old session")
		}})
	s.triggerIPResolve("link-up")
	waitFor(t, "the old round", func() bool { return oldDials.Load() == 1 })

	s.stopIPResolve()
	s.configureIPResolve(ipResolveConfig{enabled: true, skipV6: true, urlV4: "http://new.example",
		dial: func(context.Context, string, string) (net.Conn, error) {
			newDials.Add(1)
			return nil, errors.New("new session")
		}})
	t.Cleanup(s.stopIPResolve)
	s.triggerIPResolve("link-up")
	waitFor(t, "the new session's round", func() bool { return newDials.Load() == 1 })
	select {
	case <-left:
	case <-time.After(time.Second):
		t.Fatal("the cancelled dial did not return")
	}
}

// fetchIPEchoHost reads the retry delay. When stop returns, that read has
// finished, so the next test can move the variable.
func TestStopIPResolve_TheFetchIsGoneBeforeTheRetryDelayMoves(t *testing.T) {
	prev := echoResolveRetryDelay
	t.Cleanup(func() { echoResolveRetryDelay = prev })
	s := newTestSession()
	t.Cleanup(s.stopIPResolve)
	s.linkState.Store(int32(liveness.StateUp))
	inDial := make(chan struct{})
	left := make(chan struct{})
	s.configureIPResolve(ipResolveConfig{
		enabled: true, skipV6: true, urlV4: "http://delay.example",
		dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(inDial)
			<-ctx.Done()
			close(left)
			return nil, ctx.Err()
		},
	})
	s.triggerIPResolve("link-up")
	select {
	case <-inDial:
	case <-time.After(5 * time.Second):
		t.Fatal("the echo dial did not start")
	}
	s.stopIPResolve()
	echoResolveRetryDelay = time.Hour
	select {
	case <-left:
	case <-time.After(time.Second):
		t.Fatal("the cancelled dial did not return")
	}
}

// A dial that ignores its context must not hold the stop. The fetch goroutine
// returns on the cancel, and none of it runs after the stop has returned.
func TestStopIPResolve_ADialThatIgnoresItsContextDoesNotHoldTheStop(t *testing.T) {
	prev := echoResolveRetryDelay
	t.Cleanup(func() { echoResolveRetryDelay = prev })
	s := newTestSession()
	t.Cleanup(s.stopIPResolve)
	s.linkState.Store(int32(liveness.StateUp))
	inDial := make(chan struct{})
	left := make(chan struct{})
	var once sync.Once
	s.configureIPResolve(ipResolveConfig{
		enabled: true, skipV6: true, urlV4: "http://slow.example",
		dial: func(context.Context, string, string) (net.Conn, error) {
			once.Do(func() { close(inDial) })
			time.Sleep(5 * time.Second)
			close(left)
			return nil, errors.New("slow")
		},
	})
	s.triggerIPResolve("link-up")
	select {
	case <-inDial:
	case <-time.After(5 * time.Second):
		t.Fatal("the echo dial did not start")
	}
	start := time.Now()
	s.stopIPResolve()
	if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
		t.Fatalf("stop took %s, want well under 100ms", elapsed)
	}
	select {
	case <-left:
		t.Fatal("stop waited for the dial")
	default:
	}
	echoResolveRetryDelay = time.Hour
	if n := fetchGoroutinesLeft(); n != 0 {
		t.Fatalf("%d fetch frames still running after stop", n)
	}
	select {
	case <-left:
	case <-time.After(6 * time.Second):
		t.Fatal("the dial did not finish")
	}
	if n := fetchGoroutinesLeft(); n != 0 {
		t.Fatalf("%d fetch frames running after the dial returned", n)
	}
}

// fetchGoroutinesLeft counts fetch frames still on a stack. The dial wrapper
// blocked inside an engine dial is fetchIPEcho.func1 and is not one of them,
// nor is triggerIPResolve.func1: the stop waits for its Done, which it calls
// before its own frame is gone.
func fetchGoroutinesLeft() int {
	buf := make([]byte, 4<<20)
	n := runtime.Stack(buf, true)
	s := string(buf[:n])
	return strings.Count(s, "fetchIPEchoHost(") +
		strings.Count(s, "fetchIPEchoRetrying(") +
		strings.Count(s, "fetchExternalIPs(") +
		strings.Count(s, "fetchIPEcho(")
}

// An echo that is asking its lookup again ends when the session does.
func TestFetchIPEchoRetrying_EndsWithTheSession(t *testing.T) {
	prev := echoResolveRetryDelay
	echoResolveRetryDelay = time.Hour
	t.Cleanup(func() { echoResolveRetryDelay = prev })
	session, end := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := fetchIPEchoRetrying(session, []string{"https://api6.example"}, func(context.Context, string, string) (net.Conn, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "api6.example", IsNotFound: true}
		}, true)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	end()
	select {
	case err := <-done:
		if !isResolutionFailure(err) {
			t.Fatalf("err = %v, want the resolution failure", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the echo outlived its session")
	}
}

func TestExternalIPEvent_VerdictIsAbsentOnlyWhenTheExitIsJudgedAbsent(t *testing.T) {
	for _, c := range []struct {
		name  string
		state int32
		want  string
	}{
		{"no echo expected", exitIPv6Unknown, "unknown"},
		{"echo pending", exitIPv6Pending, "unknown"},
		{"exit carries IPv6", exitIPv6Carried, "unknown"},
		{"exit has no IPv6", exitIPv6Absent, "absent"},
	} {
		s := newTestSession()
		events := collectEvents(t, IPEvent)
		s.exitIPv6.Store(c.state)
		s.setExternalIPState(s.ipGen.Load(), externalIPState{IPv4: "203.0.113.7", IPv6Error: "unreachable"})
		got := events()
		if len(got) != 1 {
			t.Fatalf("%s: %d events, want 1", c.name, len(got))
		}
		var st externalIPState
		if err := json.Unmarshal([]byte(got[0]), &st); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if st.IPv6Verdict != c.want {
			t.Errorf("%s: verdict = %q, want %q", c.name, st.IPv6Verdict, c.want)
		}
	}
}

func TestReemitSessionState_ServerChangeClearsTheIPv6Verdict(t *testing.T) {
	s := newTestSession()
	events := collectEvents(t, IPEvent)
	s.configureIPResolve(ipResolveConfig{enabled: true})
	s.noteExitSelection("", &serverinfo.Selection{Strategy: "url-test", Total: 2, Selected: &serverinfo.Server{Index: 0, Host: "a.example"}})
	s.exitIPv6.Store(exitIPv6Absent)
	s.setExternalIPState(s.ipGen.Load(), externalIPState{IPv4: "203.0.113.7", IPv6Error: "unreachable"})
	prev := `{"strategy":"url-test","total":2,"selected":{"index":0,"host":"a.example"}}`
	s.noteExitSelection(prev, &serverinfo.Selection{Strategy: "url-test", Total: 2, Selected: &serverinfo.Server{Index: 1, Host: "b.example"}})

	s.x.reemitSessionState(s)
	got := events()
	if len(got) != 2 || !strings.Contains(got[0], `"ipv6Verdict":"absent"`) || !strings.Contains(got[1], `"ipv6Verdict":"unknown"`) {
		t.Fatalf("events = %v", got)
	}
}
