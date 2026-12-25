package pinger

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type panickingConn struct {
	net.Conn
	in string
}

func (c panickingConn) panicIn(call string) {
	if c.in == call {
		panic("a bad record")
	}
}

func (c panickingConn) Read(b []byte) (int, error)  { c.panicIn("read"); return c.Conn.Read(b) }
func (c panickingConn) Write(b []byte) (int, error) { c.panicIn("write"); return c.Conn.Write(b) }
func (c panickingConn) Close() error                { c.panicIn("close"); return c.Conn.Close() }

func TestAPanicCostsItsOwnLinkAlone(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	previous := linkEngines
	t.Cleanup(func() { linkEngines = previous })
	linkEngines = []linkEngine{{
		engine: "test",
		match:  func(string, string) bool { return true },
		open: func(_ context.Context, link string, _ SessionSettings, _ Way, _ bool) (dialFunc, func(), error) {
			conn := panickingConn{in: link}
			conn.panicIn("open")
			return func(ctx context.Context, network, address string) (net.Conn, error) {
				conn.panicIn("dial")
				dialed, err := (&net.Dialer{}).DialContext(ctx, network, address)
				return panickingConn{dialed, link}, err
			}, func() { conn.panicIn("release") }, nil
		},
	}}
	links := []string{"skip", "open", "dial", "write", "read", "release", "close", "sound"}
	results := Measure(Request{Links: links, ProbeURL: server.URL, TimeoutMs: 5000, Admit: func(_ context.Context, link string) (*Admission, error) {
		panickingConn{in: link}.panicIn("skip")
		return nil, nil
	}})
	for i, result := range results {
		if alive := links[i] == "sound" || links[i] == "close"; result.Alive != alive || !alive && result.Error != ErrNotMeasured.Error() {
			t.Errorf("a panic in %s: %+v", links[i], result)
		}
	}
}

func TestAPanicInTheCheckKeepsThePing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	previous := linkEngines
	steadyPages[server.URL] = true
	t.Cleanup(func() { linkEngines = previous; delete(steadyPages, server.URL) })
	for _, in := range []string{"open", "dial", "write", "read", "close", "release"} {
		opened := 0
		linkEngines = []linkEngine{{
			engine: "test",
			match:  func(string, string) bool { return true },
			open: func(context.Context, string, SessionSettings, Way, bool) (dialFunc, func(), error) {
				conn := panickingConn{}
				if opened++; opened > 1 {
					conn.in = in
				}
				conn.panicIn("open")
				return func(ctx context.Context, network, address string) (net.Conn, error) {
					conn.panicIn("dial")
					dialed, err := (&net.Dialer{}).DialContext(ctx, network, address)
					return panickingConn{dialed, conn.in}, err
				}, func() { conn.panicIn("release") }, nil
			},
		}}
		if result := Measure(Request{Links: []string{"a"}, ProbeURL: server.URL, CheckCut: true})[0]; !result.Alive || opened != 2 {
			t.Errorf("a panic in %s after %d openings: %+v", in, opened, result)
		}
	}
}

func TestAPanicAtTheEndOfTheCheckStaysWithIt(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		requests := bufio.NewReader(server)
		for _, burst := range []int{1, askedAtOnce} {
			for range burst {
				_, _ = http.ReadRequest(requests)
			}
			_, _ = io.WriteString(server, strings.Repeat("HTTP/1.1 204 No Content\r\n\r\n", burst))
		}
		_, _ = io.Copy(io.Discard, server)
	}()
	opened := 0
	open := func(context.Context) (dialFunc, func(), error) {
		if opened++; opened > 1 {
			return nil, nil, errors.New("no more")
		}
		return func(context.Context, string, string) (net.Conn, error) {
			return panickingConn{client, "close"}, nil
		}, func() { _ = client.Close() }, nil
	}
	go func() { time.Sleep(time.Second); _ = client.Close() }() // its own Close only panics
	if verdict := checkCarry(t.Context(), open, "http://page.test/", 100*time.Millisecond); verdict != carryUnknown || opened != 2 {
		t.Errorf("verdict %d after %d openings", verdict, opened)
	}
}

func TestAPingFollowsNoRedirect(t *testing.T) {
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusFound)
		_, _ = io.WriteString(w, "moved")
	}))
	defer server.Close()
	if _, err := probe(context.Background(), server.URL+"/ping", (&net.Dialer{}).DialContext); err != nil {
		t.Error(err)
	}
	if len(asked) != probeSamples || strings.Contains(strings.Join(asked, ""), "elsewhere") {
		t.Errorf("asked for %q", asked)
	}
}

func TestNothingIsSampledAfterWhatWasNotMeasured(t *testing.T) {
	dials := 0
	_, err := probe(context.Background(), "http://site.test/", func(context.Context, string, string) (net.Conn, error) {
		if dials++; dials > 1 {
			return nil, context.DeadlineExceeded
		}
		return nil, ErrNotMeasured
	})
	if dials != 1 || !errors.Is(err, ErrNotMeasured) {
		t.Errorf("%d dials, %v", dials, err)
	}
}
