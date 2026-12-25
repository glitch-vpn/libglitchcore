package pinger

import (
	"bufio"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// pageAnswer is as long as Google's generate_204 answer.
var pageAnswer = "HTTP/1.1 204 No Content\r\nX-Pad: " + strings.Repeat("x", 148) + "\r\n\r\n"

// answerPage answers each request; answer returns false to close the connection.
func answerPage(conn net.Conn, answer func(request int, w io.Writer) bool) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for request := 1; ; request++ {
		if _, err := http.ReadRequest(reader); err != nil || !answer(request, conn) {
			return
		}
	}
}

func answerAlways(_ int, w io.Writer) bool {
	_, err := io.WriteString(w, pageAnswer)
	return err == nil
}

// verdictThrough runs the check in simulated time. nets are the networks its
// connections meet in turn, the last one for the rest.
func verdictThrough(t *testing.T, answer func(int, io.Writer) bool, nets ...*network) (verdict carryVerdict, took time.Duration, opened int) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		open := func(context.Context) (dialFunc, func(), error) {
			n := nets[min(opened, len(nets)-1)]
			opened++
			return func(ctx context.Context, _, _ string) (net.Conn, error) {
				client, clientSide := net.Pipe()
				serverSide, server := net.Pipe()
				n.join(clientSide, serverSide)
				go answerPage(server, answer)
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(2 * n.delay):
				}
				return client, nil
			}, func() {}, nil
		}
		start := time.Now()
		verdict = checkCarry(t.Context(), open, "http://page.test/", carrySilence)
		took = time.Since(start)
		time.Sleep(time.Hour) // the packets still on their way
	})
	return verdict, took, opened
}

func TestCheckCarry_ACutServer(t *testing.T) {
	for name, cut := range map[string]*network{
		"25 packets":        {packets: 25},
		"16 KiB":            {downBytes: 16 << 10},
		"20 KB":             {downBytes: 20000},
		"25 packets, far":   {packets: 25, delay: 300 * time.Millisecond},
		"16 KiB, far":       {downBytes: 16 << 10, delay: 300 * time.Millisecond},
		"16 KiB, near":      {downBytes: 16 << 10, delay: 25 * time.Millisecond},
		"25 packets, usual": {packets: 25, delay: 50 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			verdict, took, opened := verdictThrough(t, answerAlways, cut)
			if verdict != carryCut || opened != 3 {
				t.Errorf("verdict %d after %d connections", verdict, opened)
			}
			t.Logf("%.1f s, %d bytes up, %d down", took.Seconds(), cut.up.Load(), cut.down.Load())
		})
	}
}

func TestCheckCarry_AGoodServerPassesOnOneConnection(t *testing.T) {
	for _, delay := range []time.Duration{0, 25, 50, 150, 300, 750} {
		good := &network{delay: delay * time.Millisecond}
		verdict, took, opened := verdictThrough(t, answerAlways, good)
		if verdict != carryPassed || opened != 1 {
			t.Errorf("%d ms one way: verdict %d after %d connections", delay, verdict, opened)
		}
		t.Logf("round trip %d ms: %.1f s, %d bytes up, %d down", 2*delay, took.Seconds(), good.up.Load(), good.down.Load())
	}
}

// The slowest answers take longer than the silence that starts the next step.
func TestCheckCarry_ASlowServerIsNotCut(t *testing.T) {
	for _, pause := range []time.Duration{time.Second, 3500 * time.Millisecond, 5 * time.Second, 8 * time.Second} {
		slow := func(request int, w io.Writer) bool {
			if request > 1 {
				time.Sleep(pause)
			}
			return answerAlways(request, w)
		}
		if verdict, _, _ := verdictThrough(t, slow, &network{delay: 50 * time.Millisecond}); verdict == carryCut {
			t.Errorf("%s an answer read as a cut", pause)
		}
	}
}

// bubbleStart is where synctest's clock begins.
var bubbleStart = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// Two holes, the second where the second connection has come as far as the
// first had, never make a cut, however long they are.
func TestCheckCarry_APatchyNetworkIsNotCut(t *testing.T) {
	placements, asked := 0, 0
	for _, delay := range []time.Duration{25 * time.Millisecond, 150 * time.Millisecond} {
		for from := 200 * time.Millisecond; from < 16*delay; from += 3 * delay {
			for _, first := range []time.Duration{2500 * time.Millisecond, 3200 * time.Millisecond, 5 * time.Second} {
				for _, second := range []time.Duration{3 * time.Second, 4 * time.Second, 6 * time.Second, 9 * time.Second, 14 * time.Second} {
					for _, shift := range []time.Duration{-300, 0, 300, 700, 1300, 2500} {
						again := 2*from + max(carrySilence, first) + shift*time.Millisecond
						holes := func(sent time.Time) bool {
							at := sent.Sub(bubbleStart)
							return at >= from && at < from+first || at >= again && at < again+second
						}
						verdict, _, opened := verdictThrough(t, answerAlways, &network{delay: delay, lost: holes})
						placements++
						if opened == 3 {
							asked++
						}
						if verdict == carryCut {
							t.Errorf("%s one way, a hole of %s at %s and one of %s at %s: cut", delay, first, from, second, again)
						}
					}
				}
			}
		}
	}
	t.Logf("%d placements, %d reached the third connection", placements, asked)
	if asked < placements/10 {
		t.Error("too few placements reached the third connection")
	}
}

// Each connection of its own network is lost for good where the network
// changed under it, and the next ones pass.
func TestCheckCarry_ConnectionsLostAtDifferentPlacesAreNotCut(t *testing.T) {
	good := &network{}
	for name, nets := range map[string][]*network{
		"one":                  {{downBytes: 9000}, good},
		"two, apart":           {{downBytes: 5000}, {downBytes: 16000}, good},
		"everything after one": {{downBytes: 9000}, {downBytes: 1}},
		"two, then no network": {{downBytes: 9000}, {downBytes: 9000}, {downBytes: 1}},
	} {
		if verdict, _, _ := verdictThrough(t, answerAlways, nets...); verdict != carryUnknown {
			t.Errorf("%s: verdict %d", name, verdict)
		}
	}
}

func TestCheckCarry_APageThatClosesProvesNothing(t *testing.T) {
	closing := func(request int, w io.Writer) bool { return request <= 6 && answerAlways(request, w) }
	if verdict, _, opened := verdictThrough(t, closing, &network{}); verdict != carryUnknown || opened != 1 {
		t.Errorf("verdict %d after %d connections", verdict, opened)
	}
}

// The first nine answers come, and the stop of the next ones is the page's own.
func TestCheckCarry_APageThatClosesAfterASilenceProvesNothing(t *testing.T) {
	closing := func(request int, w io.Writer) bool {
		if request > answeredWell+3 {
			time.Sleep(7 * time.Second)
			return false
		}
		return answerAlways(request, w)
	}
	if verdict, _, opened := verdictThrough(t, closing, &network{}); verdict != carryUnknown || opened != 3 {
		t.Errorf("verdict %d after %d connections", verdict, opened)
	}
}

// Whatever does not take requests sent at once stays silent for a server that
// carries everything.
func TestCheckCarry_APageThatTakesOneRequestAtATimeIsNotACut(t *testing.T) {
	for _, taken := range []int{0, 1, 5} { // of those sent at once
		some := func(request int, w io.Writer) bool { return request > 1+taken || answerAlways(request, w) }
		if verdict, _, opened := verdictThrough(t, some, &network{delay: 50 * time.Millisecond}); verdict != carryUnknown || opened != 1 {
			t.Errorf("%d taken: verdict %d after %d connections", taken, verdict, opened)
		}
	}
}

// A device that slept, or whose clock was set, may have lost its connections.
func TestCheckCarry_AJumpOfTheClockProvesNothing(t *testing.T) {
	clock := wallClock
	t.Cleanup(func() { wallClock = clock })
	for _, jump := range []time.Duration{-time.Hour, time.Hour} {
		for read := 1; ; read++ {
			reads := 0
			wallClock = func() time.Time {
				if reads++; reads >= read {
					return clock().Add(jump)
				}
				return clock()
			}
			verdict, _, _ := verdictThrough(t, answerAlways, &network{packets: 25})
			if reads < read {
				break // the check is over before the jump
			}
			if read%2 == 0 && verdict != carryUnknown { // between the two reads of one wait
				t.Errorf("%s at read %d: verdict %d", jump, read, verdict)
			}
		}
	}
}

func TestMeasure_ACancelledCheckMeasuresNothing(t *testing.T) {
	page := "http://steady.test/"
	steadyPages[page] = true
	previous := linkEngines
	t.Cleanup(func() { delete(steadyPages, page); linkEngines = previous })
	synctest.Test(t, func(t *testing.T) {
		cut := &network{packets: 25}
		linkEngines = []linkEngine{{
			engine: "test", match: func(string, string) bool { return true },
			open: func(context.Context, string, SessionSettings, Way, bool) (dialFunc, func(), error) {
				return func(context.Context, string, string) (net.Conn, error) {
					client, clientSide := net.Pipe()
					serverSide, server := net.Pipe()
					cut.join(clientSide, serverSide)
					go answerPage(server, answerAlways)
					return client, nil
				}, func() {}, nil
			},
		}}
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(4*time.Second, cancel)
		results := MeasureWithResults(ctx, Request{Links: []string{"a"}, ProbeURL: page, CheckCut: true}, nil, nil)
		if len(results) != 1 || results[0].Error != ErrNotMeasured.Error() {
			t.Errorf("results %+v", results)
		}
		time.Sleep(time.Hour)
	})
}

// A server in use is not opened a second time, which would take its session.
func TestMeasure_AnAdmittedLinkIsNotCheckedForACut(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	previous := linkEngines
	steadyPages[server.URL] = true
	t.Cleanup(func() { linkEngines = previous; delete(steadyPages, server.URL) })
	dial := (&net.Dialer{}).DialContext
	opened := 0
	linkEngines = []linkEngine{{
		engine: "test", match: func(string, string) bool { return true },
		open: func(context.Context, string, SessionSettings, Way, bool) (dialFunc, func(), error) {
			opened++
			return dial, func() {}, nil
		},
	}}
	admission := func(through *Dialer) *Admission {
		return &Admission{Within: t.Context(), Through: through, Void: func() bool { return false }, Done: func() {}}
	}
	for name, tt := range map[string]struct {
		admitted *Admission
		want     int
	}{
		"nobody uses it":       {nil, 2},
		"opened for the ping":  {admission(nil), 1},
		"by the session's way": {admission(&Dialer{Engine: "test", Dial: dial, Release: func() {}}), 0},
	} {
		opened = 0
		result := Measure(Request{Links: []string{"a"}, ProbeURL: server.URL, CheckCut: true,
			Admit: func(context.Context, string) (*Admission, error) { return tt.admitted, nil }})[0]
		if !result.Alive || opened != tt.want {
			t.Errorf("%s: %+v after %d openings, want %d", name, result, opened, tt.want)
		}
	}
}

func TestCheckCarry_OverHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Pad", strings.Repeat("x", 100))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	pageRoots = x509.NewCertPool()
	pageRoots.AddCert(server.Certificate())
	defer func() { pageRoots = nil }()
	for name, tt := range map[string]struct {
		between *network
		want    carryVerdict
	}{
		"25 packets": {&network{packets: 25, delay: 10 * time.Millisecond}, carryCut},
		"16 KiB":     {&network{downBytes: 16 << 10, delay: 10 * time.Millisecond}, carryCut},
		"uncut":      {&network{delay: 10 * time.Millisecond}, carryPassed},
	} {
		port := tt.between.relay(t, server.Listener.Addr().(*net.TCPAddr).Port)
		open := func(context.Context) (dialFunc, func(), error) {
			return func(ctx context.Context, network, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", port))
			}, func() {}, nil
		}
		if verdict := checkCarry(t.Context(), open, "https://example.com/", time.Second); verdict != tt.want {
			t.Errorf("%s: verdict %d, want %d", name, verdict, tt.want)
		}
		t.Logf("%s: %d packets, %d bytes up, %d down", name, tt.between.carried.Load(), tt.between.up.Load(), tt.between.down.Load())
	}
}

func TestCheckCarry_ACancelEndsIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(4*time.Second, cancel)
		start := time.Now()
		cut := &network{packets: 25}
		open := func(context.Context) (dialFunc, func(), error) {
			return func(context.Context, string, string) (net.Conn, error) {
				client, clientSide := net.Pipe()
				serverSide, server := net.Pipe()
				cut.join(clientSide, serverSide)
				go answerPage(server, answerAlways)
				return client, nil
			}, func() {}, nil
		}
		if verdict := checkCarry(ctx, open, "http://page.test/", carrySilence); verdict != carryUnknown {
			t.Errorf("verdict %d", verdict)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("ended %s after the start", took)
		}
		time.Sleep(time.Hour)
	})
}

// A page of the user's own may fall silent, close or be long by its own rule.
// It is asked for samples of the delay, whatever it does.
func TestMeasure_AnotherPageIsAskedForTheDelayAlone(t *testing.T) {
	for name, answer := range map[string]func(int, io.Writer) bool{
		"steady": answerAlways,
		"silent after two": func(request int, w io.Writer) bool {
			return request > 2 || answerAlways(request, w)
		},
		"closes after one": func(request int, w io.Writer) bool { return request == 1 && answerAlways(request, w) },
		"three kilobytes": func(_ int, w io.Writer) bool {
			_, err := fmt.Fprintf(w, "HTTP/1.1 200 OK\r\nContent-Length: 3072\r\n\r\n%s", strings.Repeat("x", 3072))
			return err == nil
		},
		"a megabyte": func(_ int, w io.Writer) bool {
			_, err := fmt.Fprintf(w, "HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n%s", strings.Repeat("x", 1<<20))
			return err == nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			page := serve(t, func(conn net.Conn) {
				answerPage(conn, func(request int, w io.Writer) bool {
					requests.Add(1)
					return answer(request, w)
				})
			})
			link := fmt.Sprintf("socks://127.0.0.1:%d#exit", socksServer(t))
			result := Measure(Request{Links: []string{link}, ProbeURL: fmt.Sprintf("http://127.0.0.1:%d/", page), TimeoutMs: 1500, CheckCut: true})[0]
			if !result.Alive || requests.Load() > 2*probeSamples {
				t.Errorf("alive %v after %d requests: %s", result.Alive, requests.Load(), result.Error)
			}
		})
	}
}

func TestCanCheckCarry(t *testing.T) {
	const page = "https://www.google.com/generate_204"
	asked := Request{CheckCut: true}
	own := Request{CheckCut: true, OwnTraffic: []byte(`{}`)}
	tunnel := Request{CheckCut: true, ThroughTunnel: func() bool { return true }}
	past := tunnel
	past.Way = func(context.Context, string) (address netip.Addr, adapter string, err error) { return }
	for name, tt := range map[string]struct {
		request    Request
		link, page string
		want       bool
	}{
		"a TCP server":                  {asked, "vless://id@server.test:443", page, true},
		"a ping that asks for no check": {Request{}, "vless://id@server.test:443", page, false},
		"the core's own page":           {asked, "vless://id@server.test:443", defaultProbeURL, true},
		"another page":                  {asked, "vless://id@server.test:443", "https://page.test/", false},
		"Cloudflare's page":             {asked, "vless://id@server.test:443", "https://cp.cloudflare.com/generate_204", false},
		"the app's own path":            {own, "vless://id@server.test:443", page, false},
		"a tunnel that stands":          {tunnel, "vless://id@server.test:443", page, false},
		"a way round it":                {past, "vless://id@server.test:443", page, true},
	} {
		if got := tt.request.canCheckCarry(lookup(tt.link).engine, tt.link, tt.page); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
