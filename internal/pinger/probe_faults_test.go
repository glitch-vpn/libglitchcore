package pinger

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
		open: func(_ context.Context, link string, _ Way, _ bool) (dialFunc, func(), error) {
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
