//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"log"
	"net"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

var (
	testQuestion = newECHQuestion("udp://192.0.2.53", "front.test")
	errNoKey     = errors.New("no key")
)

// echResolver answers every asking the same way until it is changed.
type echResolver struct {
	asked int
	after time.Duration
	list  string // "" for a failure
	life  time.Duration
	deaf  bool // answers after its question was given up, too
}

func (r *echResolver) ask(ctx context.Context) ([]byte, time.Duration, error) {
	r.asked++
	answer := *r
	if answer.deaf {
		time.Sleep(answer.after)
	} else {
		select {
		case <-time.After(answer.after):
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	if answer.list == "" {
		return nil, 0, errNoKey
	}
	return []byte(answer.list), answer.life, nil
}

type echFlow struct {
	list string
	err  error
	took time.Duration
}

func (r *echResolver) flow(ctx context.Context, s *InstanceSockets) echFlow {
	start := time.Now()
	list, err := s.usableECHList(ctx, testQuestion, r.ask)
	return echFlow{string(list), err, time.Since(start)}
}

// start is a flow whose question has been asked by the time it returns.
func (r *echResolver) start(ctx context.Context, s *InstanceSockets) <-chan echFlow {
	flow := make(chan echFlow, 1)
	go func() { flow <- r.flow(ctx, s) }()
	synctest.Wait()
	return flow
}

// inECHSession runs a session that has the list "old", past its life.
func inECHSession(t *testing.T, test func(t *testing.T, s *InstanceSockets, r *echResolver)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		s := newInstanceSockets()
		defer s.Close()
		r := &echResolver{list: "old", life: time.Minute}
		if got := r.flow(t.Context(), s); got != (echFlow{list: "old"}) {
			t.Fatalf("the first flow: %+v", got)
		}
		time.Sleep(2 * time.Minute)
		r.asked = 0
		test(t, s, r)
	})
}

func (r *echResolver) requireFlow(t *testing.T, s *InstanceSockets, want echFlow) {
	t.Helper()
	if got := r.flow(t.Context(), s); got.list != want.list || !errors.Is(got.err, want.err) || got.took != want.took {
		t.Errorf("flow %+v, want %+v", got, want)
	}
	synctest.Wait()
}

func TestAnAnswerOfTheNetworkBeforeAResetIsNotKept(t *testing.T) {
	inECHSession(t, func(t *testing.T, s *InstanceSockets, r *echResolver) {
		r.after, r.list, r.life, r.deaf = 500*time.Millisecond, "of the old network", time.Hour, true
		waiting := r.start(t.Context(), s)
		time.Sleep(100 * time.Millisecond)
		s.Reset()
		synctest.Wait()
		if got := <-waiting; !errors.Is(got.err, net.ErrClosed) || got.took != 100*time.Millisecond {
			t.Errorf("the flow the reset met: %+v", got)
		}
		time.Sleep(time.Second)
		r.after, r.list = 0, "of the new network"
		r.requireFlow(t, s, echFlow{list: "of the new network"})
	})
}

func TestAFailureOfTheNetworkBeforeAResetSaysNothingOfTheNew(t *testing.T) {
	inECHSession(t, func(t *testing.T, s *InstanceSockets, r *echResolver) {
		r.after, r.list, r.deaf = 500*time.Millisecond, "", true
		r.start(t.Context(), s)
		time.Sleep(100 * time.Millisecond)
		s.Reset()
		time.Sleep(300 * time.Millisecond)
		r.after, r.list, r.life = 600*time.Millisecond, "new", time.Hour
		waiting := r.start(t.Context(), s)
		time.Sleep(200 * time.Millisecond) // the old asking has failed by now
		r.requireFlow(t, s, echFlow{list: "new", took: 400 * time.Millisecond})
		if got := <-waiting; got.list != "new" {
			t.Errorf("the flow that asked: %+v", got)
		}
		if r.asked != 2 {
			t.Errorf("asked %d times", r.asked)
		}
	})
}

func TestFlowsWaitTogetherForOneAsking(t *testing.T) {
	for name, answer := range map[string]echResolver{
		"silent":  {after: time.Hour},
		"failing": {},
	} {
		t.Run(name, func(t *testing.T) {
			inECHSession(t, func(t *testing.T, s *InstanceSockets, r *echResolver) {
				*r = answer
				wait := min(answer.after, time.Second)
				flows := make(chan echFlow, 50)
				for range 50 {
					go func() { flows <- r.flow(t.Context(), s) }()
				}
				synctest.Wait()
				if wait > 0 {
					time.Sleep(900 * time.Millisecond)
					r.requireFlow(t, s, echFlow{list: "old", took: 100 * time.Millisecond})
				}
				for range 50 {
					if got := <-flows; got.list != "old" || got.err != nil || got.took != wait {
						t.Fatalf("a flow of the burst: %+v", got)
					}
				}
				for range 100 { // over 20 seconds
					r.requireFlow(t, s, echFlow{list: "old"})
					time.Sleep(200 * time.Millisecond)
				}
				if r.asked != 1 {
					t.Errorf("asked %d times", r.asked)
				}
				time.Sleep(echRetryPause)
				r.requireFlow(t, s, echFlow{list: "old"}) // asks again, and does not wait
				synctest.Wait()
				if r.asked != 2 {
					t.Errorf("asked %d times after the pause", r.asked)
				}
			})
		})
	}
}

func TestALateKeyIsKept(t *testing.T) {
	inECHSession(t, func(t *testing.T, s *InstanceSockets, r *echResolver) {
		r.after, r.list, r.life = 3*time.Second, "late", time.Hour
		r.requireFlow(t, s, echFlow{list: "old", took: time.Second})
		time.Sleep(3 * time.Second)
		r.requireFlow(t, s, echFlow{list: "late"})
		time.Sleep(maxECHListLife)
		r.after, r.list = 500*time.Millisecond, "next"
		r.requireFlow(t, s, echFlow{list: "next", took: 500 * time.Millisecond})
		if r.asked != 2 {
			t.Errorf("asked %d times", r.asked)
		}
	})
}

func TestAFlowThatGivesUpLeavesTheAsking(t *testing.T) {
	inECHSession(t, func(t *testing.T, s *InstanceSockets, r *echResolver) {
		r.after, r.list, r.life = 800*time.Millisecond, "new", time.Hour
		short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if got := r.flow(short, s); !errors.Is(got.err, context.DeadlineExceeded) {
			t.Errorf("the short flow: %+v", got)
		}
		r.requireFlow(t, s, echFlow{list: "new", took: 700 * time.Millisecond})
		if r.asked != 1 {
			t.Errorf("asked %d times", r.asked)
		}
	})
}

func TestASessionUsesNoKeyOfAnother(t *testing.T) {
	inECHSession(t, func(t *testing.T, s *InstanceSockets, r *echResolver) {
		r.list = ""
		other := newInstanceSockets()
		r.requireFlow(t, other, echFlow{err: errNoKey})
		other.Close()
		r.requireFlow(t, s, echFlow{list: "old"})
		r.requireFlow(t, other, echFlow{err: net.ErrClosed})
	})
}

func TestFlowsWaitAfterAResetThoughTheKeyFailedBefore(t *testing.T) {
	inECHSession(t, func(t *testing.T, s *InstanceSockets, r *echResolver) {
		r.list = ""
		r.requireFlow(t, s, echFlow{list: "old"})
		s.Reset()
		r.after, r.list, r.life = 500*time.Millisecond, "new", time.Hour
		r.requireFlow(t, s, echFlow{list: "new", took: 500 * time.Millisecond})
	})
}

func TestWithNoKeyYetTheAskingsPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newInstanceSockets()
		defer s.Close()
		r := &echResolver{}
		r.requireFlow(t, s, echFlow{err: errNoKey})
		time.Sleep(300 * time.Millisecond)
		short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if got := r.flow(short, s); !errors.Is(got.err, errNoKey) || got.took != 100*time.Millisecond {
			t.Errorf("a flow that gives up within the pause: %+v", got)
		}
		flows := make(chan echFlow, 50)
		for range 50 {
			go func() { flows <- r.flow(t.Context(), s) }()
		}
		for range 50 {
			if got := <-flows; !errors.Is(got.err, errNoKey) || got.took != 600*time.Millisecond {
				t.Fatalf("a flow of the pause: %+v", got)
			}
		}
		if r.asked != 2 {
			t.Errorf("asked %d times", r.asked)
		}
		r.list, r.life = "first", time.Minute
		r.requireFlow(t, s, echFlow{list: "first", took: echFirstRetryPause})
		s.Reset()
	})
}

// The path can be the user's own.
func TestTheLogNamesNoPathOfADNSServer(t *testing.T) {
	said := make(lines, 64)
	previous := log.Writer()
	log.SetOutput(said)
	t.Cleanup(func() { log.SetOutput(previous) })
	const server = "https://dns.test/private-path"
	s := newInstanceSockets()
	defer s.Close()
	_, err := s.usableECHList(t.Context(), newECHQuestion(server, "front.test"), func(context.Context) ([]byte, time.Duration, error) {
		return nil, 0, &url.Error{Op: "Post", URL: server, Err: errNoKey}
	})
	if !errors.Is(err, errNoKey) {
		t.Fatal(err)
	}
	for {
		line := <-said
		if strings.Contains(line, "private-path") {
			t.Errorf("the log says %q", line)
		}
		if strings.Contains(line, "gave no ECH key") {
			if !strings.Contains(line, "dns.test") {
				t.Errorf("the log names no server: %q", line)
			}
			return
		}
	}
}

func TestAFailureIsSaidOnceUntilAKeyComes(t *testing.T) {
	said := make(lines, 64)
	previous := log.Writer()
	log.SetOutput(said)
	t.Cleanup(func() { log.SetOutput(previous) })
	warnings := func() (count int) {
		for len(said) > 0 {
			if strings.Contains(<-said, "gave no ECH key") {
				count++
			}
		}
		return count
	}
	inECHSession(t, func(t *testing.T, s *InstanceSockets, r *echResolver) {
		fail := func(times int) {
			r.list = ""
			for range times {
				r.requireFlow(t, s, echFlow{list: "old"})
				time.Sleep(time.Minute)
			}
		}
		fail(3)
		if count := warnings(); count != 1 {
			t.Errorf("%d warnings of three failures", count)
		}
		s.Reset()
		fail(2)
		if count := warnings(); count != 0 {
			t.Errorf("%d more warnings after a reset", count)
		}
		r.list, r.life = "old", time.Second
		r.requireFlow(t, s, echFlow{list: "old"})
		time.Sleep(time.Minute)
		r.requireFlow(t, s, echFlow{list: "old"})
		time.Sleep(time.Minute)
		fail(2)
		if count := warnings(); count != 1 {
			t.Errorf("%d warnings after a key had come", count)
		}
	})
}

// The monotonic clock stands still while a machine sleeps.
func TestAListsLifeIsOfTheWallClock(t *testing.T) {
	s := newInstanceSockets()
	defer s.Close()
	r := &echResolver{list: "list", life: time.Minute}
	r.flow(t.Context(), s)
	if until := s.echLists[testQuestion].until; strings.Contains(until.String(), "m=") {
		t.Errorf("it ends at %v", until)
	}
}
