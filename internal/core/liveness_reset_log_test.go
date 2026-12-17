package core

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

func TestLiveness_ResetLogSaysWhy(t *testing.T) {
	logs := captureLogs(t, 1)
	// stdoutMirror starts here, outside the synctest bubble.
	emitLog(logfmt.Info, "test", "warmup")
	synctest.Test(t, func(t *testing.T) {
		s := newTestSession()
		link := &fakeTunnel{}
		link.cut.Store(true)
		timings := defaultLivenessTimings()
		timings.idle = 17 * time.Second
		s.startLiveness(livenessParams{
			timings: timings,
			probe:   link.probe,
			traffic: link.traffic,
			reset:   func() {},
		})
		defer s.stopLiveness()

		want := []string{
			"reset server connections: the link read down, next in 10s",
			"reset server connections: the link read down, next in 30s",
			"reset server connections: the link read down, next in 60s",
			"reset server connections: the link read down, next in 17s",
		}
		time.Sleep(timings.stall + timings.probeTimeout - time.Millisecond)
		synctest.Wait()
		if got := resetReasonLines(logs); len(got) != 0 {
			t.Fatalf("reset log before the link read down: %v", got)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		assertResetReasons(t, logs, want[:1])
		for i, wait := range []time.Duration{10 * time.Second, 30 * time.Second, 60 * time.Second} {
			time.Sleep(wait - time.Millisecond)
			synctest.Wait()
			if got := resetReasonLines(logs); len(got) != i+1 {
				t.Fatalf("before retry %d: %v", i+1, messagesOf(got))
			}
			time.Sleep(time.Millisecond)
			synctest.Wait()
			assertResetReasons(t, logs, want[:i+2])
		}
	})
}

func TestLiveness_RequestedResetLogsTheNetwork(t *testing.T) {
	logs := captureLogs(t, 1)
	// stdoutMirror starts here, outside the synctest bubble.
	emitLog(logfmt.Info, "test", "warmup")
	synctest.Test(t, func(t *testing.T) {
		s := newTestSession()
		link := &fakeTunnel{latency: time.Second}
		s.startLiveness(livenessParams{probe: link.probe, reset: func() {}})
		defer s.stopLiveness()

		time.Sleep(500 * time.Millisecond)
		s.x.requestServerConnectionReset()
		synctest.Wait()
		assertResetReasons(t, logs, []string{"reset server connections: the network beneath changed"})
	})
}

func resetReasonLines(logs func() []capturedLog) []capturedLog {
	var got []capturedLog
	for _, entry := range logs() {
		if strings.HasPrefix(entry.Message, "reset server connections:") {
			got = append(got, entry)
		}
	}
	return got
}

func assertResetReasons(t *testing.T, logs func() []capturedLog, want []string) {
	t.Helper()
	got := resetReasonLines(logs)
	if len(got) != len(want) {
		t.Fatalf("reset lines = %v, want %v", messagesOf(got), want)
	}
	for i, entry := range got {
		if entry.code != LogEvent || entry.Level != "info" || entry.Component != "liveness" || entry.Message != want[i] {
			t.Fatalf("line %d = %+v, want info liveness %q", i, entry, want[i])
		}
	}
}

func messagesOf(entries []capturedLog) []string {
	out := make([]string, len(entries))
	for i, entry := range entries {
		out[i] = entry.Message
	}
	return out
}
