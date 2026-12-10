package core

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTrafficBlockNoticeReportsAnUnavailableSink(t *testing.T) {
	ctl := &CoreController{}
	replaceController(t, ctl)
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	previous := blockAdapter
	defer func() { blockAdapter = previous }()
	f := &fakeBlockAdapter{err: errors.New("test adapter unavailable")}
	blockAdapter = trafficBlockAdapter{os: f, rulesReady: true}

	publishTrafficBlockNoticeLocked(trafficBlockEvent{On: true}, nil, false, false)
	raw, _ := ctl.trafficBlockJSON.Load().(string)
	var event trafficBlockEvent
	if err := json.Unmarshal([]byte(raw), &event); err != nil {
		t.Fatal(err)
	}
	if !event.On || !strings.Contains(event.Error, f.err.Error()) || !slices.Equal(f.calls, []string{"park"}) {
		t.Fatalf("event = %+v, operations = %v", event, f.calls)
	}
}

type fakeBlockAdapter struct {
	calls []string
	sink  *fakeBlockSink
	err   error
}

type fakeBlockSink struct {
	os     *fakeBlockAdapter
	intact bool
}

func (s *fakeBlockSink) Intact() bool { return s.intact }

func (s *fakeBlockSink) Close() error {
	s.os.calls = append(s.os.calls, "unpark")
	return nil
}

func (f *fakeBlockAdapter) openSink(routes []netip.Prefix) (trafficBlockSink, error) {
	f.calls = append(f.calls, "park")
	if f.err != nil {
		return nil, f.err
	}
	f.sink = &fakeBlockSink{os: f, intact: true}
	return f.sink, nil
}

func (f *fakeBlockAdapter) openPermit() (func(), error) {
	f.calls = append(f.calls, "permit")
	return func() { f.calls = append(f.calls, "drop permit") }, nil
}

func TestTrafficBlockAdapterTracksTheStaticRulesAndSink(t *testing.T) {
	f := &fakeBlockAdapter{}
	a := trafficBlockAdapter{os: f}
	now := time.Now()
	if err := a.reconcile(true, now); err != nil || len(f.calls) != 0 {
		t.Fatalf("before static rules: %v, %v", err, f.calls)
	}
	a.rulesReady = true
	if err := a.reconcile(true, now); err != nil {
		t.Fatal(err)
	}

	// A local-setting rewrite and a BFE restart both drop the permit first.
	a.pause()
	f.calls = append(f.calls, "rewrite")
	if err := a.reconcile(true, now); err != nil {
		t.Fatal(err)
	}
	a.pause()
	a.rulesReady = false
	if err := a.reconcile(true, now); err != nil {
		t.Fatal(err)
	}
	a.rulesReady = true
	f.calls = append(f.calls, "BFE running")
	if err := a.reconcile(true, now); err != nil {
		t.Fatal(err)
	}

	f.sink.intact = false
	if err := a.reconcile(true, now); err == nil || a.closePermit != nil {
		t.Fatalf("lost sink: %v, permit still open %t", err, a.closePermit != nil)
	}
	if err := a.reconcile(true, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	a.pause()
	f.calls = append(f.calls, "remove static rules")
	if err := a.reconcile(false, now); err != nil {
		t.Fatal(err)
	}
	want := []string{"park", "permit", "drop permit", "rewrite", "permit", "drop permit", "BFE running", "permit",
		"drop permit", "unpark", "park", "permit", "drop permit", "remove static rules", "unpark"}
	if !slices.Equal(f.calls, want) {
		t.Fatalf("operations = %v, want %v", f.calls, want)
	}
}

func TestTrafficBlockAdapterReportsParkFailureAndShutsDown(t *testing.T) {
	unavailable := errors.New("test adapter unavailable")
	f := &fakeBlockAdapter{err: unavailable}
	a := trafficBlockAdapter{os: f, rulesReady: true}
	now := time.Now()
	if err := a.reconcile(true, now); !errors.Is(err, unavailable) || a.closePermit != nil {
		t.Fatalf("failed park = %v, permit %t", err, a.closePermit != nil)
	}
	f.err = nil
	if err := a.reconcile(true, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := a.unpark(); err != nil {
		t.Fatal(err)
	}
	want := []string{"park", "park", "permit", "drop permit", "unpark"}
	if !slices.Equal(f.calls, want) {
		t.Fatalf("operations = %v, want %v", f.calls, want)
	}
}
