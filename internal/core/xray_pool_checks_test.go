//go:build !no_xray

package core

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/app/observatory"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

// madeUpServers answer a check after the time each is given, never with none, and
// refuse it after a negative one.
type madeUpServers struct {
	mu      sync.Mutex
	takes   map[string]time.Duration
	checks  int
	open    int
	openMax int
	broken  chan struct{}
}

// breakChecks fails every check that waits, as a reset does by closing the
// connections.
func (s *madeUpServers) breakChecks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.broken)
	s.broken = make(chan struct{})
}

func (s *madeUpServers) set(server string, takes time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.takes[server] = takes
}

func (s *madeUpServers) ask(ctx context.Context, server string) (time.Duration, error) {
	s.mu.Lock()
	takes, broken := s.takes[server], s.broken
	s.checks++
	s.open++
	s.openMax = max(s.openMax, s.open)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.open--
	}()
	var answer, refusal <-chan time.Time
	if takes > 0 {
		answer = time.After(takes)
	} else if takes < 0 {
		refusal = time.After(-takes)
	}
	select {
	case <-answer:
		return takes, nil
	case <-refusal:
		return 0, errors.New("refused")
	case <-broken:
		return 0, errors.New("closed")
	case <-ctx.Done():
		return 0, errors.New("no answer")
	}
}

func (s *madeUpServers) counts() (checks, open, openMax int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checks, s.open, s.openMax
}

func startPoolChecks(t *testing.T, s *madeUpServers, pools ...string) *xrayPoolChecks {
	s.broken = make(chan struct{})
	c := newXrayPoolChecks(&observatory.Config{ProbeInterval: int64(time.Minute), SubjectSelector: pools})
	c.ask = s.ask
	c.ctx, c.cancel = context.WithCancel(t.Context())
	c.servers = func(pool string) (servers []string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for server := range s.takes {
			if strings.HasPrefix(server, pool) {
				servers = append(servers, server)
			}
		}
		slices.Sort(servers)
		return servers
	}
	_ = c.Start()
	return c
}

func told(t *testing.T, c *xrayPoolChecks) map[string]*observatory.OutboundStatus {
	t.Helper()
	seen, err := c.GetObservation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	servers := map[string]*observatory.OutboundStatus{}
	for _, status := range seen.(*observatory.ObservationResult).Status {
		servers[status.OutboundTag] = status
	}
	return servers
}

// fastest is the server xray's leastping gives a new connection of a pool, ""
// for none, and how long the connection waited for it.
func fastest(t *testing.T, c *xrayPoolChecks, pool string) (server string, waited time.Duration) {
	t.Helper()
	asked := time.Now()
	least := int64(99999999)
	for tag, status := range told(t, c) {
		if strings.HasPrefix(tag, pool) && status.Alive && (status.Delay < least || status.Delay == least && tag < server) {
			server, least = tag, status.Delay
		}
	}
	return server, time.Since(asked)
}

func requireFastest(t *testing.T, c *xrayPoolChecks, pool, want string, after time.Duration) {
	t.Helper()
	if got, waited := fastest(t, c, pool); got != want || waited != after {
		t.Errorf("a connection of %s goes to %q after %s, want %q after %s", pool, got, waited, want, after)
	}
}

// A connection opened at once after a start or a reset waits for the first
// server that answers, a second at most, and goes to the one that worked when
// none does.
func TestXrayPoolChecks_AConnectionWaitsForTheFirstAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := &madeUpServers{takes: map[string]time.Duration{"proxy-0": 40 * time.Millisecond, "proxy-1": 200 * time.Millisecond, "proxy-2": 0}}
		c := startPoolChecks(t, servers, "proxy-")
		requireFastest(t, c, "proxy-", "proxy-0", 40*time.Millisecond)
		time.Sleep(10 * time.Second)

		servers.set("proxy-0", 0)
		reset := false
		c.askAgain(func() { reset = true })
		requireFastest(t, c, "proxy-", "proxy-1", 200*time.Millisecond)
		requireFastest(t, c, "proxy-", "proxy-1", 0)
		if !reset {
			t.Error("the connections were not reset")
		}

		servers.set("proxy-1", 0)
		c.askAgain(func() {})
		requireFastest(t, c, "proxy-", "proxy-1", xrayFirstAnswerWait)
		requireFastest(t, c, "proxy-", "proxy-1", 0)
		time.Sleep(xrayCheckTimeout)
		requireFastest(t, c, "proxy-", "", 0)
		_ = c.Close()
	})
}

// Each choice of servers goes by its own: a quick answer in one does not take
// from another the server that works, and one that is dead holds nobody up for
// longer than the second.
func TestXrayPoolChecks_EveryPoolKeepsItsOwnServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := &madeUpServers{takes: map[string]time.Duration{"proxy-0": 40 * time.Millisecond, "rg-a-0": 0, "rg-a-1": 2 * time.Second, "rg-b-0": 0, "rg-b-1": 0}}
		c := startPoolChecks(t, servers, "proxy-", "rg-a-", "rg-b-")
		time.Sleep(10 * time.Second)
		requireFastest(t, c, "proxy-", "proxy-0", 0)
		c.askAgain(func() {})
		requireFastest(t, c, "rg-a-", "rg-a-1", xrayFirstAnswerWait)
		requireFastest(t, c, "proxy-", "proxy-0", 0)
		_ = c.Close()
	})
}

// Random and roundrobin take every server that is not told as dead. One that
// answers nothing is given to nobody once another has answered, neither in the
// first round nor as a later one or a reset asks it again.
func TestXrayPoolChecks_ASilentServerIsGivenToNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := &madeUpServers{takes: map[string]time.Duration{"proxy-0": 40 * time.Millisecond, "proxy-1": 0, "proxy-2": 60 * time.Millisecond}}
		c := startPoolChecks(t, servers, "proxy-")
		began := time.Now()
		for step := range 4 * 60 * 20 {
			if step == 150*20 {
				c.askAgain(func() {})
			}
			if status := told(t, c)["proxy-1"]; status == nil || status.Alive {
				t.Fatalf("the silent server is given out %s after the start", time.Since(began))
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = c.Close()
	})
}

// A server that refused is not taken for a good one when a reset ends the round
// before another has answered.
func TestXrayPoolChecks_AFailureOutlivesAReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := &madeUpServers{takes: map[string]time.Duration{"proxy-0": 40 * time.Millisecond, "proxy-1": 200 * time.Millisecond}}
		c := startPoolChecks(t, servers, "proxy-")
		time.Sleep(10 * time.Second)
		servers.set("proxy-0", -10*time.Millisecond)
		c.askAgain(func() {})
		time.Sleep(50 * time.Millisecond)
		servers.set("proxy-0", 0)
		servers.set("proxy-1", 0)
		c.askAgain(func() {})
		time.Sleep(xrayFirstAnswerWait)
		requireFastest(t, c, "proxy-", "proxy-1", 0)
		_ = c.Close()
	})
}

// A network that comes and goes resets the session faster than a server
// answers. Each reset ends the checks of the one before it, and what it broke
// is held against no server.
func TestXrayPoolChecks_ResetsOneAfterAnother(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := &madeUpServers{takes: map[string]time.Duration{"proxy-0": 300 * time.Millisecond, "proxy-1": 200 * time.Millisecond, "proxy-2": 0}}
		c := startPoolChecks(t, servers, "proxy-")
		time.Sleep(10 * time.Second)
		for range 50 {
			c.askAgain(servers.breakChecks)
			time.Sleep(100 * time.Millisecond)
		}
		if _, _, most := servers.counts(); most != 3 {
			t.Errorf("%d checks were open at once, want one a server", most)
		}
		for server := range servers.takes {
			servers.set(server, 0)
		}
		c.askAgain(servers.breakChecks)
		time.Sleep(xrayFirstAnswerWait)
		requireFastest(t, c, "proxy-", "proxy-1", 0)
		_ = c.Close()
	})
}

// The minute can be over while a reset closes the connections. What that breaks
// is held against no server either.
func TestXrayPoolChecks_ARoundThatBeginsInsideAReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := &madeUpServers{takes: map[string]time.Duration{"proxy-0": 200 * time.Millisecond, "proxy-1": 0}}
		c := startPoolChecks(t, servers, "proxy-")
		time.Sleep(time.Minute + xrayCheckTimeout - 100*time.Millisecond)
		servers.set("proxy-0", 0)
		c.askAgain(func() {
			before, _, _ := servers.counts()
			time.Sleep(150 * time.Millisecond)
			if checks, _, _ := servers.counts(); checks != before+2 {
				t.Errorf("%d checks began inside the reset, want 2", checks-before)
			}
			servers.breakChecks()
			synctest.Wait()
		})
		time.Sleep(xrayFirstAnswerWait)
		requireFastest(t, c, "proxy-", "proxy-0", 0)
		_ = c.Close()
	})
}

// The round's own time can be over while a reset closes the connections, and a
// check it broke can end after both.
func TestXrayPoolChecks_ABrokenCheckThatEndsLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := &madeUpServers{takes: map[string]time.Duration{"proxy-0": 200 * time.Millisecond}}
		c := startPoolChecks(t, servers, "proxy-")
		time.Sleep(10 * time.Second)
		servers.set("proxy-0", 0)
		c.ask = func(ctx context.Context, server string) (time.Duration, error) {
			_, err := servers.ask(ctx, server)
			time.Sleep(200 * time.Millisecond)
			return 0, err
		}
		c.askAgain(func() {})
		time.Sleep(xrayCheckTimeout - 50*time.Millisecond)
		c.askAgain(func() {
			servers.breakChecks()
			time.Sleep(100 * time.Millisecond)
		})
		time.Sleep(xrayFirstAnswerWait)
		requireFastest(t, c, "proxy-", "proxy-0", 0)
		_ = c.Close()
	})
}

func TestXrayPoolChecks_AskOnceAMinuteAndNothingAfterTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := &madeUpServers{takes: map[string]time.Duration{"proxy-0": 40 * time.Millisecond, "proxy-1": 0}}
		c := startPoolChecks(t, servers, "proxy-")
		time.Sleep(10*time.Minute + time.Second)
		if checks, _, _ := servers.counts(); checks != 20 {
			t.Errorf("%d checks of two servers in ten minutes", checks)
		}
		c.askAgain(func() {})
		synctest.Wait()
		began := time.Now()
		_ = c.Close()
		asked, open, _ := servers.counts()
		if open != 0 || time.Since(began) != 0 {
			t.Errorf("the end took %s and left %d checks", time.Since(began), open)
		}
		c.askAgain(func() {})
		requireFastest(t, c, "proxy-", "proxy-0", 0)
		time.Sleep(5 * time.Minute)
		if checks, _, _ := servers.counts(); checks != asked {
			t.Errorf("%d checks after the end", checks-asked)
		}
	})
}

// frontOf carries connections to the server at port until silent is set, and
// takes what comes in after that without an answer.
func frontOf(t *testing.T, port int) (link string, silent *atomic.Bool) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	silent = new(atomic.Bool)
	carry := func(to, from net.Conn) {
		defer to.Close()
		defer from.Close()
		data := make([]byte, 4096)
		for {
			n, err := from.Read(data)
			if err != nil {
				return
			}
			if !silent.Load() {
				_, _ = to.Write(data[:n])
			}
		}
	}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				_ = client.Close()
				continue
			}
			go carry(server, client)
			go carry(client, server)
		}
	}()
	return "socks5://" + listener.Addr().String(), silent
}

// The session's own reset leads its balancer to a server that answers, and no
// check counts as the user's traffic.
func TestXrayReset_LeavesTheServerThatFellSilent(t *testing.T) {
	site := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(site.Close)
	exit := relayingSocks(t)
	var links []string
	silent := map[string]*atomic.Bool{}
	for i := range 3 {
		link, isSilent := frontOf(t, exit)
		links = append(links, link)
		silent["proxy-"+strconv.Itoa(i)] = isSilent
	}
	s := &engineSession{x: &CoreController{}, engine: "xray", links: links, opts: engineOpts{probeURL: site.URL}}
	built, err := s.buildXray()
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.startXray(built, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(run.close)
	waitFor(t, "every server's answer", func() bool {
		alive := 0
		for _, status := range told(t, run.checks) {
			if status.Alive {
				alive++
			}
		}
		return alive == len(links)
	})
	inUse, _ := fastest(t, run.checks, "proxy-")
	if rx, tx := run.users.read(); rx != 0 || tx != 0 {
		t.Errorf("the checks count as the user's traffic, %d bytes in and %d out", rx, tx)
	}

	silent[inUse].Store(true)
	run.watches().link.reset()
	opened := false
	for range 20 {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := probeOnce(ctx, site.URL, run.dial(xrayconfig.AppTrafficTag))
		cancel()
		if opened = err == nil; opened {
			break
		}
	}
	if !opened {
		t.Fatalf("no page opens past %s, which fell silent", inUse)
	}
}
