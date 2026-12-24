package core

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
)

// pageServer answers the probe's page over pipes. A connection falls silent
// after packets reads and writes, unless that is zero.
type pageServer struct {
	latency time.Duration
	packets atomic.Int64
	// closesAfter closes a connection once it has answered so often.
	closesAfter int
	// everyOtherDeaf leaves each second connection without an answer.
	everyOtherDeaf bool
	holes          []hole
	dials, answers atomic.Int64
	received       atomic.Uint64
}

// hole is a time in which no answer comes.
type hole struct{ from, to time.Time }

func holeIn(from, length time.Duration) hole {
	start := time.Now().Add(from)
	return hole{start, start.Add(length)}
}

func (p *pageServer) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	deaf := p.dials.Add(1)%2 == 0 && p.everyOtherDeaf
	client, server := net.Pipe()
	go p.serve(server, deaf)
	context.AfterFunc(ctx, func() { client.Close() })
	return client, nil
}

func (p *pageServer) serve(conn net.Conn, deaf bool) {
	defer conn.Close()
	requests := bufio.NewReader(conn)
	for answered := 0; p.closesAfter == 0 || answered < p.closesAfter; answered++ {
		if _, err := http.ReadRequest(requests); err != nil {
			return
		}
		if limit := p.packets.Load(); deaf || limit > 0 && int64(2*answered+2) > limit {
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		time.Sleep(p.latency)
		for _, hole := range p.holes {
			if now := time.Now(); now.After(hole.from) && now.Before(hole.to) {
				time.Sleep(hole.to.Sub(now))
			}
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n"); err != nil {
			return
		}
		p.answers.Add(1)
	}
}

// receive is one flow of the user's that gets n bytes.
func (p *pageServer) receive(s *engineSession, n uint64) {
	p.received.Add(n)
	new(flowReceipt).add(n, &s.cut)
}

// browse gives the session a small flow every second until the test ends.
func (p *pageServer) browse(t *testing.T, s *engineSession, n uint64) {
	go func() {
		second := time.NewTicker(time.Second)
		defer second.Stop()
		for {
			select {
			case <-second.C:
				p.receive(s, n)
			case <-t.Context().Done():
				return
			}
		}
	}()
}

func (p *pageServer) follow(t *testing.T, s *engineSession, reset func()) {
	s.startLiveness(livenessParams{
		engine:  "test",
		traffic: counted(func() (uint64, uint64) { return p.received.Load(), 0 }),
		reset:   reset,
	}.probing(p.dial, "http://probe.test/"))
	t.Cleanup(func() {
		s.stopLiveness()
		time.Sleep(time.Minute) // for the answers under way
	})
}

func readsUp(s *engineSession) bool {
	up, _, known := s.livenessSnapshot()
	return up || !known
}

func waitCut(t *testing.T, s *engineSession) time.Duration {
	t.Helper()
	began := time.Now()
	for readsUp(s) {
		if time.Since(began) > 2*time.Minute {
			t.Fatal("a cut server still reads up")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return time.Since(began)
}

const smallFlow = 16 << 10

func cutServer() *pageServer {
	server := &pageServer{latency: 100 * time.Millisecond}
	server.packets.Store(25)
	return server
}

func TestServerCut_ReadsDownAfterTwoSilences(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, s := cutServer(), newTestSession()
		var resets atomic.Int64
		server.follow(t, s, func() { resets.Add(1) })
		server.browse(t, s, smallFlow)
		if took := waitCut(t, s); took < 26*time.Second || took > 40*time.Second {
			t.Fatalf("read down after %v", took)
		}
		// The first probe, then two checks, each with a probe of its own.
		if dials := server.dials.Load(); dials != 5 {
			t.Fatalf("%d connections were made", dials)
		}
		if !linkIs(s, liveness.StateUp) || resets.Load() != 0 {
			t.Fatal("a cut reset the connections that still carry")
		}
	})
}

func TestServerCut_IsNotSaidOf(t *testing.T) {
	servers := map[string]*pageServer{
		"a slow server":                        {latency: 5 * time.Second},
		"a page that closes after ten answers": {latency: 100 * time.Millisecond, closesAfter: 10},
		"a page that closes after each answer": {closesAfter: 1},
		"a page that never answers":            {},
		"connections lost before any answer":   {latency: 100 * time.Millisecond, everyOtherDeaf: true},
	}
	servers["a page that never answers"].packets.Store(1)
	for name, server := range servers {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newTestSession()
				server.follow(t, s, nil)
				server.browse(t, s, smallFlow)
				for range 30 * 60 {
					time.Sleep(time.Second)
					if s.cut.stands() {
						t.Fatal("called cut")
					}
				}
				// A check that dialled again would show here 32 times over.
				if dials := server.dials.Load(); dials < 2 || dials > 150 {
					t.Fatalf("%d connections were made", dials)
				}
			})
		})
	}
	t.Run("a network with one hole", func(t *testing.T) {
		for try := range 14 * 2 {
			from, length := time.Duration(10+try/2)*time.Second, 10*time.Second
			if try%2 == 1 {
				length = time.Minute
			}
			synctest.Test(t, func(t *testing.T) {
				server, s := &pageServer{latency: 200 * time.Millisecond}, newTestSession()
				server.holes = []hole{holeIn(from, length)}
				server.follow(t, s, nil)
				server.browse(t, s, smallFlow)
				for range 300 {
					time.Sleep(time.Second)
					if s.cut.stands() {
						t.Fatalf("a hole of %v at %v was called a cut", length, from)
					}
				}
			})
		}
	})
	t.Run("a network with a hole and then an outage", func(t *testing.T) {
		for outage := 26 * time.Second; outage < 34*time.Second; outage += time.Second {
			synctest.Test(t, func(t *testing.T) {
				server, s := &pageServer{latency: 200 * time.Millisecond}, newTestSession()
				server.holes = []hole{holeIn(17*time.Second, 9*time.Second), holeIn(outage, time.Minute)}
				server.follow(t, s, nil)
				server.browse(t, s, smallFlow)
				for range 300 {
					time.Sleep(time.Second)
					if s.cut.stands() {
						t.Fatalf("an outage at %v was called a cut", outage)
					}
				}
			})
		}
	})
	t.Run("servers picked for each connection", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			server, s := cutServer(), newTestSession()
			s.exitPerConnection.Store(true)
			server.follow(t, s, nil)
			server.browse(t, s, smallFlow)
			time.Sleep(10 * time.Minute)
			if server.dials.Load() != 1 || s.cut.stands() {
				t.Fatal("checked")
			}
		})
	})
}

func TestServerCut_IsNotAskedAboutWhileLargeFlowsArrive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, s := cutServer(), newTestSession()
		server.follow(t, s, nil)
		server.browse(t, s, smallFlow/2)
		download := new(flowReceipt)
		for range 10 * 60 {
			time.Sleep(time.Second)
			server.received.Add(smallFlow)
			download.add(smallFlow, &s.cut)
		}
		if dials := server.dials.Load(); dials != 1 {
			t.Fatalf("%d connections were made", dials)
		}
	})
}

func TestServerCut_ASessionOfSmallFlowsIsCheckedEverLessOften(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, s := new(pageServer), newTestSession()
		server.follow(t, s, nil)
		server.browse(t, s, 1<<10)
		time.Sleep(time.Hour)
		// 64, 128, 256 and 512 KiB, then 1 MiB each time: six checks in 3.5 MiB.
		if dials, answers := server.dials.Load(), server.answers.Load(); dials != 7 || answers != 1+6*cutCheckRequests {
			t.Fatalf("%d connections, %d answers", dials, answers)
		}
	})
}

func TestServerCut_Ends(t *testing.T) {
	selection := func(host string) *serverinfo.Selection {
		return &serverinfo.Selection{Strategy: "url-test", Total: 2, Selected: &serverinfo.Server{Host: host}}
	}
	for name, c := range map[string]struct {
		end    func(*pageServer, *engineSession)
		within time.Duration
	}{
		"with a large flow": {func(p *pageServer, s *engineSession) { p.receive(s, carriedFlowBytes) }, 0},
		"with the network": {func(_ *pageServer, s *engineSession) {
			s.x.requestServerConnectionReset()
			synctest.Wait()
		}, 0},
		"with the balancer's server": {func(_ *pageServer, s *engineSession) {
			s.noteExitSelection(mustJSON(t, selection("a.test")), selection("b.test"))
		}, 0},
		"with a check that passes": {func(p *pageServer, _ *engineSession) { p.packets.Store(0) }, 35 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, s := cutServer(), newTestSession()
				server.follow(t, s, func() {})
				for !s.cut.stands() {
					server.receive(s, smallFlow)
					time.Sleep(time.Second)
				}
				c.end(server, s)
				time.Sleep(c.within)
				if !readsUp(s) {
					t.Fatal("still reads down")
				}
			})
		})
	}
}

func TestServerCut_IsCheckedAgainAtGrowingDistances(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, s := cutServer(), newTestSession()
		server.follow(t, s, nil)
		for !s.cut.stands() {
			server.receive(s, smallFlow)
			time.Sleep(time.Second)
		}
		answers := server.answers.Load()
		time.Sleep(time.Hour)
		if !s.cut.stands() {
			t.Fatal("the verdict went by itself")
		}
		// 12 answers and a short probe each; an idle link has 120 probes an hour.
		if checks := (server.answers.Load() - answers - 120) / 13; checks < 11 || checks > 15 {
			t.Fatalf("%d checks in an hour", checks)
		}
	})
}

func TestServerCut_AStopDoesNotWaitForACheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, s := cutServer(), newTestSession()
		server.follow(t, s, nil)
		server.browse(t, s, smallFlow)
		for server.dials.Load() < 2 {
			time.Sleep(100 * time.Millisecond)
		}
		time.Sleep(5 * time.Second)
		began := time.Now()
		s.stopLiveness()
		if took := time.Since(began); took != 0 {
			t.Fatalf("the stop took %v", took)
		}
		dials := server.dials.Load()
		time.Sleep(time.Minute)
		if s.cut.stands() || server.dials.Load() != dials {
			t.Fatal("the check outlived the session")
		}
	})
}

func TestServerCut_ARolledBackChangeKeepsTheVerdict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, old, restored := cutServer(), newTestSession(), newTestSession()
		old.cut.epoch.Store(7)
		old.cut.said.Store(8)
		restored.linkState.Store(int32(liveness.StateUp))
		restored.cut.takeOver(&old.cut)
		t.Cleanup(func() { time.Sleep(time.Minute) })
		restored.resumeLiveness(livenessParams{engine: "test"}.probing(server.dial, "http://probe.test/"))
		defer restored.stopLiveness()
		if readsUp(restored) {
			t.Fatal("the verdict was lost")
		}
		server.packets.Store(0)
		time.Sleep(35 * time.Second)
		if !readsUp(restored) {
			t.Fatal("the restored session is not checked again")
		}
	})
}

// cuttingRelay passes the first packets of each connection to target, both
// directions together, and then holds it open in silence, until carries is set.
func cuttingRelay(t *testing.T, target int, carries *atomic.Bool) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)))
			if err != nil {
				client.Close()
				continue
			}
			var passed atomic.Int64
			pass := func(to, from net.Conn) {
				defer to.Close()
				packet := make([]byte, 1400)
				for {
					n, err := from.Read(packet)
					if err != nil {
						return
					}
					if passed.Add(1) > 25 && !carries.Load() {
						continue
					}
					if _, err := to.Write(packet[:n]); err != nil {
						return
					}
				}
			}
			go pass(server, client)
			go pass(client, server)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

// Both engines tell a cut by their own flows, and a flow they carry ends it.
func TestServerCut_InARunningEngine(t *testing.T) {
	wait := cutSuspicionWait
	cutSuspicionWait = time.Second
	t.Cleanup(func() { cutSuspicionWait = wait })
	page := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write(make([]byte, 256<<10))
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go page.Serve(listener)
	t.Cleanup(func() { page.Close() })
	site := "http://" + listener.Addr().String()

	for engine := range testLaunches {
		t.Run(engine, func(t *testing.T) {
			if engine == "mihomo" {
				skipWhereMihomoRaces(t)
			}
			// mihomo keeps a file open in its folder for the life of the process.
			home, err := os.MkdirTemp("", "glitch-server-cut-test")
			if err != nil {
				t.Fatal(err)
			}
			var carries atomic.Bool
			x := &CoreController{}
			t.Cleanup(x.closeCurrent)
			port, address := loopbackProxyPort(t)
			if result := x.engineStart(engine, EngineStartRequest{
				Config: "socks://127.0.0.1:" + strconv.Itoa(cuttingRelay(t, relayingSocks(t), &carries)) + "#exit",
				Opts: map[string]string{
					"proxyPort": port, "geoAssetsDir": home, "resolveExternalIp": "0", "probeUrl": site + "/generate_204",
					"livenessProbeTimeoutSec": "2", "livenessSilenceSec": "1", "livenessStallSec": "1", "livenessQuickIntervalSec": "1",
				},
			}); result != glitchCoreResultSuccess {
				t.Fatalf("start = %d", result)
			}
			waitFor(t, "the link", func() bool { s := x.current.Load(); return s != nil && linkIs(s, liveness.StateUp) })
			s := x.current.Load()
			dialer, err := xproxy.SOCKS5("tcp", address, nil, xproxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			open := func() {
				conn, err := dialer.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				_, _ = io.WriteString(conn, "GET /page HTTP/1.1\r\nHost: site\r\nConnection: close\r\n\r\n")
				_, _ = io.Copy(io.Discard, conn)
			}
			for range 6 {
				open()
			}
			waitFor(t, "the cut to be told", func() bool { return !readsUp(s) })
			carries.Store(true)
			open()
			waitFor(t, "a carried page to end it", func() bool { return readsUp(s) })
		})
	}
}
