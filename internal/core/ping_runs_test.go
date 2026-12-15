package core

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestMeasurePingsJSONKeepsActiveRunsIndependent(t *testing.T) {
	testCtx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	held := map[string]chan context.Context{
		"a-held": make(chan context.Context, 1),
		"b-held": make(chan context.Context, 1),
	}
	finishB := make(chan struct{})
	usePingOpener(t, func(ctx context.Context, _, link string) (*pinger.Dialer, error) {
		if started, ok := held[link]; ok {
			started <- ctx
			var finish <-chan struct{}
			if link == "b-held" {
				finish = finishB
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-testCtx.Done():
				return nil, testCtx.Err()
			case <-finish:
			}
		}
		return &pinger.Dialer{Dial: dialPingFixture, Release: func() {}}, nil
	})
	events := make(chan string, 8)
	setStatusSink(func(code int32, message string) {
		if code == PingResultEvent {
			events <- message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })

	type reply struct {
		wire []byte
		err  error
	}
	startRun := func(id string) (<-chan reply, context.Context) {
		t.Helper()
		request := fmt.Sprintf(`{"runId":%q,"engine":"xray","concurrency":1,"probeUrl":"http://probe.invalid/","links":[%q,%q]}`, id, id+"-fast", id+"-held")
		done := make(chan reply, 1)
		go func() {
			wire, err := MeasurePingsJSON([]byte(request))
			done <- reply{wire, err}
		}()
		select {
		case ctx := <-held[id+"-held"]:
			return done, ctx
		case <-testCtx.Done():
			t.Fatalf("run %q never reached its second link", id)
			return nil, nil
		}
	}
	readEvent := func(id string, index int, alive bool) pinger.Result {
		t.Helper()
		select {
		case wire := <-events:
			var event pingResultEvent
			if err := json.Unmarshal([]byte(wire), &event); err != nil {
				t.Fatal(err)
			}
			if event.RunID != id || event.Index != index || event.Alive != alive {
				t.Fatalf("event = %s, want run %q, index %d, alive %t", wire, id, index, alive)
			}
			return event.Result
		case <-testCtx.Done():
			t.Fatalf("no event for run %q, index %d", id, index)
			return pinger.Result{}
		}
	}
	checkReply := func(done <-chan reply, first, second pinger.Result) {
		t.Helper()
		select {
		case res := <-done:
			if res.err != nil {
				t.Fatal(res.err)
			}
			var batch []pinger.Result
			if err := json.Unmarshal(res.wire, &batch); err != nil {
				t.Fatal(err)
			}
			if len(batch) != 2 || batch[0] != first || batch[1] != second {
				t.Fatalf("batch = %+v, want %+v and %+v", batch, first, second)
			}
		case <-testCtx.Done():
			t.Fatal("run never answered")
		}
	}

	doneA, ctxA := startRun("a")
	doneB, ctxB := startRun("b")
	firstA := readEvent("a", 0, true)
	firstB := readEvent("b", 0, true)
	if got, err := MeasurePingsJSON([]byte(`{"runId":"a","engine":"xray","probeUrl":"http://probe.invalid/","links":["duplicate"]}`)); err != nil || string(got) != "[]" {
		t.Fatalf("duplicate run reply = %s, %v, want []", got, err)
	}
	if err := ctxA.Err(); err != nil {
		t.Fatalf("duplicate request interrupted the first run: %v", err)
	}
	if got, err := MeasurePingsJSON([]byte(`{"cancel":"a"}`)); err != nil || string(got) != "[]" {
		t.Fatalf("cancel reply = %s, %v, want []", got, err)
	}
	canceledA := readEvent("a", 1, false)
	if !strings.Contains(canceledA.Error, "context canceled") {
		t.Fatalf("canceled run result = %+v", canceledA)
	}
	checkReply(doneA, firstA, canceledA)
	if err := ctxB.Err(); err != nil {
		t.Fatalf("canceling run a interrupted run b: %v", err)
	}
	select {
	case res := <-doneB:
		t.Fatalf("run b answered while its second probe was held: %s, %v", res.wire, res.err)
	default:
	}
	close(finishB)
	checkReply(doneB, firstB, readEvent("b", 1, true))
	select {
	case extra := <-events:
		t.Fatalf("unexpected ping result event: %s", extra)
	default:
	}
}
