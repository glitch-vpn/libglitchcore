//go:build windows

package core

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// useFakeSwitch lets the switch go on and off with no filtering engine, and
// records both among the hold's calls.
func useFakeSwitch(t *testing.T, f *fakeReplaceFilters) (turn func(on bool, deleteErr error) error) {
	t.Helper()
	replaceController(t, &CoreController{})
	trafficBlockMu.Lock()
	switchState, adapter := trafficBlock, blockAdapter
	trafficBlock, blockAdapter = trafficBlockHold{known: true}, trafficBlockAdapter{}
	trafficBlockMu.Unlock()
	previousSID, previousInstall, previousDelete := currentServiceSID, installTrafficBlock, deleteInstalledTrafficBlock
	currentServiceSID = func() (string, error) { return "S-1-5-80-1-2-3-4-5", nil }
	installTrafficBlock = func(outsideTunnelSpec, trafficBlockRecord) error {
		f.note("switch on")
		return nil
	}
	var deleteErr error
	deleteInstalledTrafficBlock = func() error {
		f.note("switch off")
		return deleteErr
	}
	t.Cleanup(func() {
		currentServiceSID, installTrafficBlock, deleteInstalledTrafficBlock = previousSID, previousInstall, previousDelete
		trafficBlockMu.Lock()
		trafficBlock, blockAdapter = switchState, adapter
		trafficBlockMu.Unlock()
	})
	return func(on bool, failure error) error {
		trafficBlockMu.Lock()
		defer trafficBlockMu.Unlock()
		deleteErr = failure
		change := trafficBlockChange{Kind: trafficBlockDelete, View: trafficBlockView{Known: true}}
		if on {
			change = trafficBlockChange{Kind: trafficBlockInstall, View: trafficBlockView{Known: true, On: true}}
		}
		return performTrafficBlockChangeLocked(change)
	}
}

func TestReplaceHoldAcrossASwitchTurnedOnAndOff(t *testing.T) {
	f := useFakeReplaceFilters(t)
	turn := useFakeSwitch(t, f)
	askReplaceHold(t, 10)
	if err := turn(true, nil); err != nil {
		t.Fatal(err)
	}
	f.want(t, "lay 1 local=true", "switch on", "lift 1")
	if err := turn(false, nil); err != nil {
		t.Fatal(err)
	}
	// The switch was on with local networks off.
	f.want(t, "lay 1 local=true", "switch on", "lift 1", "lay 2 local=false", "switch off")
	endReplaceHold("the test ends it")
	if f.holds() {
		t.Fatal("the hold's filters outlived it")
	}
}

func TestReplaceHoldLaysNothingWhileTheSwitchIsOn(t *testing.T) {
	f := useFakeReplaceFilters(t)
	turn := useFakeSwitch(t, f)
	if err := turn(true, nil); err != nil {
		t.Fatal(err)
	}
	x := runningController(t)
	askReplaceHold(t, 10)
	requestStop(t, x, &x.xraySession, func() {})
	requestStart(t, x, &x.xraySession)(nil)
	f.want(t, "switch on")

	askReplaceHold(t, 10)
	failed := errors.New("bfe down")
	if err := turn(false, failed); !errors.Is(err, failed) {
		t.Fatalf("turn-off = %v", err)
	}
	f.want(t, "switch on", "lay 1 local=false", "switch off", "lift 1")

	endReplaceHold("the test ends it")
	if err := turn(false, nil); err != nil {
		t.Fatal(err)
	}
	if f.holds() {
		t.Fatal("a turn-off outside a replace laid the hold's filters")
	}
}

// fakeFilterSession keeps what a WFP session would: filters take effect when
// their transaction commits, and go when the session closes, unless one of them
// or the session is persistent.
type fakeFilterSession struct {
	flags    uint32
	refuseAt int // the filter the engine refuses, counted from 1; 0 for none
	pending  []uint32
	effect   []uint32
	closed   bool
}

func (s *fakeFilterSession) transaction(fn func() error) error {
	s.pending = nil
	if err := fn(); err != nil {
		return err
	}
	s.effect = append(s.effect, s.pending...)
	return nil
}

func (s *fakeFilterSession) addSublayer() error { return nil }

func (s *fakeFilterSession) addFilter(_ outsideTunnelFilter, flags uint32) error {
	if len(s.pending)+1 == s.refuseAt {
		return errors.New("the engine refused a filter")
	}
	s.pending = append(s.pending, flags)
	return nil
}

func (s *fakeFilterSession) close() {
	s.closed = true
	if s.flags&fwpmSessionFlagDynamic != 0 {
		s.effect = slices.DeleteFunc(s.effect, func(flags uint32) bool {
			return flags&(fwpmFilterFlagPersistent|fwpmFilterFlagBoottime) == 0
		})
	}
}

// useFakeFilterSessions leaves layReplaceHold itself in place over a fake
// engine; refuseAt applies to the sessions opened from then on.
func useFakeFilterSessions(t *testing.T) (sessions *[]*fakeFilterSession, refuseAt *int) {
	t.Helper()
	sessions, refuseAt = new([]*fakeFilterSession), new(int)
	previousSID, previousOpen := currentServiceSID, openFilterSession
	currentServiceSID = func() (string, error) { return "S-1-5-80-1-2-3-4-5", nil }
	openFilterSession = func(flags uint32) (filterSession, error) {
		session := &fakeFilterSession{flags: flags, refuseAt: *refuseAt}
		*sessions = append(*sessions, session)
		return session, nil
	}
	t.Cleanup(func() {
		endReplaceHold("the test is over")
		currentServiceSID, openFilterSession = previousSID, previousOpen
	})
	return sessions, refuseAt
}

// The filters go in while the old session still runs. When one of them cannot,
// none is in effect, the request says so, and the old session and the switch to
// the next one go on as if it had not been asked.
func TestReplaceHoldThatFailsHalfwayLeavesNothing(t *testing.T) {
	sessions, refuseAt := useFakeFilterSessions(t)
	x := runningController(t)
	life := recordLifecycle(t)
	seconds := 10
	ask := func() int32 {
		return x.applyTrafficBlock(trafficBlockRequest{HoldSeconds: &seconds, LocalNetworks: true})
	}

	*refuseAt = 5
	if code := ask(); code != ResultError {
		t.Fatalf("a hold with a refused filter = %d, want %d", code, ResultError)
	}
	if s := (*sessions)[0]; len(s.effect) != 0 || !s.closed || replaceHoldActive() {
		t.Fatalf("after the refusal %d filters are in effect, the session closed %t, the hold active %t", len(s.effect), s.closed, replaceHoldActive())
	}
	if !x.xraySession.runsSession(0) || len(life.snapshot()) != 0 {
		t.Fatalf("the refusal reached the old session: running %t, lifecycle %v", x.xraySession.running.Load(), life.snapshot())
	}
	requestStop(t, x, &x.xraySession, func() {})
	requestStart(t, x, &x.mihomoSession)(nil)
	if !x.mihomoSession.running.Load() || len(*sessions) != 1 {
		t.Fatalf("the switch after a refusal: running %t, %d filter sessions", x.mihomoSession.running.Load(), len(*sessions))
	}

	// A second request that fails leaves the hold that stands whole.
	*refuseAt = 0
	if code := ask(); code != ResultSuccess {
		t.Fatalf("hold = %d", code)
	}
	held := (*sessions)[1]
	whole := len(held.effect)
	*refuseAt = 5
	if code := ask(); code != ResultError || held.closed || len(held.effect) != whole || whole == 0 {
		t.Fatalf("a second request refused = %d: the first hold has %d of %d filters, closed %t", code, len(held.effect), whole, held.closed)
	}
}

// A process that dies runs none of the hold's ends: the engine closes its
// session for it.
func TestReplaceHoldGoesWithAServiceThatDies(t *testing.T) {
	sessions, _ := useFakeFilterSessions(t)
	askReplaceHold(t, 10)
	session := (*sessions)[0]
	if len(session.effect) == 0 {
		t.Fatal("nothing was held")
	}
	session.close()
	if len(session.effect) != 0 {
		t.Fatalf("%d filters outlived the process", len(session.effect))
	}
}

// A filter that named the switch's provider could not be added while the
// switch is off, and would keep the switch from being removed while it is on.
func TestReplaceHoldFiltersGoWithTheProcess(t *testing.T) {
	for _, filter := range betweenSessionsFilters(outsideTunnelSpec{ServiceSID: "S-1-5-80-9", TunLUID: 7, LocalNetworks: true}) {
		flags := dynamicFilterFlags(filter)
		if flags&(fwpmFilterFlagPersistent|fwpmFilterFlagBoottime) != 0 {
			t.Errorf("%s outlives the process: flags %#x", filter.Name, flags)
		}
		if (flags == fwpmFilterFlagClearActionRight) != filter.Hard {
			t.Errorf("%s: flags %#x, hard %t", filter.Name, flags, filter.Hard)
		}
		if built := trafficBlockWFPFilter(windows.GUID{}, nil, flags, layerALEAuthConnectV4, filter.Weight, fwpActionBlock); built.ProviderKey != nil {
			t.Errorf("%s names the switch's provider", filter.Name)
		}
	}
}

func TestReplaceHoldAsksThePhysicalResolvers(t *testing.T) {
	useFakeReplaceFilters(t)
	// No resolver is asked for a name that is none; which one refused it shows
	// in the error.
	refusedBySystem := func() bool {
		_, err := lookupIPv4(context.Background(), "not..a.name")
		if err == nil {
			t.Fatal("a name that is none resolved")
		}
		var system *net.DNSError
		return errors.As(err, &system)
	}
	if !refusedBySystem() {
		t.Fatal("without a hold the system's resolver was not asked")
	}
	askReplaceHold(t, 10)
	if refusedBySystem() {
		t.Fatal("during a hold the system's resolver was asked, whose questions the hold drops")
	}
}
