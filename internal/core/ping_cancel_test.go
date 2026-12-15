package core

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestMeasurePingsJSONCancelsRunningProbe(t *testing.T) {
	dialing := make(chan struct{})
	dialDone := make(chan struct{})
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var opened atomic.Int32
	usePingOpener(t, func(context.Context, string, string) (*pinger.Dialer, error) {
		opened.Add(1)
		return &pinger.Dialer{
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				close(dialing)
				<-ctx.Done()
				close(dialDone)
				return nil, ctx.Err()
			},
			Release: func() { <-release },
		}, nil
	})
	type reply struct {
		wire []byte
		err  error
	}
	call := func(wire string) <-chan reply {
		done := make(chan reply, 1)
		go func() {
			data, err := MeasurePingsJSON([]byte(wire))
			done <- reply{data, err}
		}()
		return done
	}
	wait := func(done <-chan reply, deadline <-chan time.Time) []byte {
		t.Helper()
		select {
		case response := <-done:
			if response.err != nil {
				t.Fatal(response.err)
			}
			return response.wire
		case <-deadline:
			t.Fatal("timed out waiting for MeasurePings reply")
			return nil
		}
	}
	run := call(`{"runId":"stop-me","engine":"xray","timeoutMs":5000,"concurrency":1,"links":["first","second","third"]}`)
	select {
	case <-dialing:
	case <-time.After(3 * time.Second):
		t.Fatal("first probe never reached the dialer")
	}
	if got, err := MeasurePingsJSON([]byte(`{"cancel":"unknown"}`)); err != nil || string(got) != "[]" {
		t.Fatalf("unknown cancel reply = %s, %v, want []", got, err)
	}
	select {
	case <-dialDone:
		t.Fatal("unknown cancel stopped the running probe")
	default:
	}

	deadline := time.After(3 * time.Second)
	if got := wait(call(`{"cancel":"stop-me"}`), deadline); string(got) != "[]" {
		t.Fatalf("cancel reply = %s, want []", got)
	}
	select {
	case <-dialDone:
	case <-deadline:
		t.Fatal("in-flight dial did not receive cancellation")
	}
	unblock()
	var results []pinger.Result
	if err := json.Unmarshal(wait(run, deadline), &results); err != nil {
		t.Fatal(err)
	}
	if opened.Load() != 1 || len(results) != 1 || results[0].Index != 0 || results[0].Alive || !strings.Contains(results[0].Error, "context canceled") {
		t.Fatalf("opened %d links and got %+v, want only the canceled first probe", opened.Load(), results)
	}
	pingRuns.Lock()
	_, active := pingRuns.cancel["stop-me"]
	pingRuns.Unlock()
	if active {
		t.Fatal("finished run is still registered")
	}
	if got, err := MeasurePingsJSON([]byte(`{"cancel":"stop-me"}`)); err != nil || string(got) != "[]" {
		t.Fatalf("finished cancel reply = %s, %v, want []", got, err)
	}
}
