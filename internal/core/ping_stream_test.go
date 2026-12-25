package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func usePingOpener(t *testing.T, open func(context.Context, string, string) (*pinger.Dialer, error)) {
	t.Helper()
	original := measurePingLinks
	t.Cleanup(func() { measurePingLinks = original })
	measurePingLinks = func(ctx context.Context, req pinger.Request, _ func(context.Context, string, string) (*pinger.Dialer, error), onResult func(pinger.Result)) []pinger.Result {
		req.OwnTraffic = json.RawMessage(`{}`)
		return original(ctx, req, open, onResult)
	}
}

func TestMeasurePingsJSONTakesTheSessionsSettingsAndTheTunnel(t *testing.T) {
	original, stands, way := measurePingLinks, tunnelStands, pingWay
	t.Cleanup(func() { measurePingLinks, tunnelStands, pingWay = original, stands, way })
	tunnelStands = func() bool { return true }
	pingWay = func() *pinger.Way { return nil }
	var got pinger.Request
	measurePingLinks = func(_ context.Context, req pinger.Request, _ func(context.Context, string, string) (*pinger.Dialer, error), _ func(pinger.Result)) []pinger.Result {
		got = req
		return nil
	}
	if _, err := MeasurePingsJSON([]byte(`{"links":["x"],"fingerprint":"firefox","muxConcurrency":8}`)); err != nil {
		t.Fatal(err)
	}
	if want := (pinger.SessionSettings{Fingerprint: "firefox", MuxConcurrency: 8}); got.SessionSettings != want {
		t.Errorf("settings = %+v", got.SessionSettings)
	}
	if got.ThroughTunnel == nil || !got.ThroughTunnel() {
		t.Error("the ping does not know that the tunnel stands")
	}
}

func TestMeasurePingsJSONStreamsResults(t *testing.T) {
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	usePingOpener(t, func(_ context.Context, _, link string) (*pinger.Dialer, error) {
		if link == "fast" {
			return &pinger.Dialer{Dial: dialPingFixture, Release: func() {}}, nil
		}
		if link == "slow" {
			<-release
		}
		return nil, errors.New("failed to open trojan://password@hidden.example:443")
	})
	events := make(chan string, 4)
	holdPost := make(chan struct{})
	slowPosting := make(chan struct{})
	markPosting := sync.OnceFunc(func() { close(slowPosting) })
	finishPost := make(chan struct{})
	allowPost := sync.OnceFunc(func() { close(finishPost) })
	defer allowPost()
	setStatusSink(func(code int32, message string) {
		if code == PingResultEvent {
			select {
			case <-holdPost:
				markPosting()
				<-finishPost
			default:
			}
			events <- message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	type reply struct {
		wire []byte
		err  error
	}
	done := make(chan reply, 1)
	go func() {
		wire, err := MeasurePingsJSON([]byte(`{"runId":"test-run","engine":"xray","concurrency":2,"probeUrl":"http://probe.invalid/","links":["slow","fast"]}`))
		done <- reply{wire, err}
	}()
	readEvent := func(wire string, index int) pingResultEvent {
		t.Helper()
		var event pingResultEvent
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(wire), &event); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(wire), &fields); err != nil {
			t.Fatal(err)
		}
		if event.RunID != "test-run" || event.Index != index || event.Engine != "xray" {
			t.Fatalf("unexpected event %s", wire)
		}
		if index == 1 && (len(fields) != 5 || !event.Alive || event.Error != "") {
			t.Fatalf("unexpected live result %s", wire)
		}
		if index == 0 && (len(fields) != 6 || event.Alive || event.DelayMs != 0 || event.Error == "") {
			t.Fatalf("unexpected event %s", wire)
		}
		if strings.Contains(wire, "password") || strings.Contains(wire, "hidden.example") {
			t.Fatalf("event leaked link content: %s", wire)
		}
		return event
	}
	var fast pingResultEvent
	select {
	case wire := <-events:
		fast = readEvent(wire, 1)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the fast ping result")
	}
	select {
	case <-done:
		t.Fatal("batch answered before the slow link finished")
	default:
	}
	close(holdPost)
	unblock()
	select {
	case <-slowPosting:
	case <-time.After(3 * time.Second):
		t.Fatal("the slow result never reached the sink")
	}
	select {
	case <-done:
		t.Fatal("batch answered while its last result was still posting")
	case <-time.After(50 * time.Millisecond):
	}
	allowPost()
	select {
	case reply := <-done:
		if reply.err != nil {
			t.Fatal(reply.err)
		}
		var results []pinger.Result
		if err := json.Unmarshal(reply.wire, &results); err != nil {
			t.Fatal(err)
		}
		var slow pingResultEvent
		select {
		case wire := <-events:
			slow = readEvent(wire, 0)
		default:
			t.Fatal("last ping result was missing when the batch answered")
		}
		if len(results) != 2 || results[0] != slow.Result || results[1] != fast.Result {
			t.Fatalf("batch results = %+v, want both streamed results in input order", results)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for batch reply")
	}
	if _, err := MeasurePingsJSON([]byte(`{"engine":"xray","links":["batch-only"]}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case extra := <-events:
		t.Fatalf("unexpected ping result event: %s", extra)
	default:
	}
}

func dialPingFixture(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		reader := bufio.NewReader(server)
		for {
			if _, err := http.ReadRequest(reader); err != nil {
				return
			}
			if _, err := io.WriteString(server, "HTTP/1.1 204 No Content\r\n\r\n"); err != nil {
				return
			}
		}
	}()
	return client, nil
}
