//go:build windows && ((!no_xray && !with_tun2socks) || (!no_mihomo && (no_xray || !with_tun2socks)))

package core

import (
	"errors"
	"slices"
	"testing"
)

// fakeAdapterSystem keeps a device as Windows does: a create finds what the
// device was, and only its removal lets the next one be made right.
type fakeAdapterSystem struct {
	spoiled bool // disabled, or under another interface id
	refuse  error
	// takenOver is another process making the adapter right once this one let go.
	takenOver bool
	steps     []string
}

func (s *fakeAdapterSystem) create() (keptAdapter, error) {
	s.steps = append(s.steps, "create")
	if s.refuse != nil {
		return nil, s.refuse
	}
	if s.takenOver {
		return &adapterTakenOver{system: s}, nil
	}
	return &fakeKeptAdapter{}, nil
}

type adapterTakenOver struct {
	fakeKeptAdapter
	system *fakeAdapterSystem
}

func (a *adapterTakenOver) Close() error {
	a.system.spoiled, a.system.refuse = false, errAdapterHeld
	return a.fakeKeptAdapter.Close()
}

func (s *fakeAdapterSystem) known() bool { return !s.spoiled }

func (s *fakeAdapterSystem) removeDevice() error {
	s.steps = append(s.steps, "remove")
	s.spoiled, s.refuse = false, nil
	return nil
}

func TestMakeAdapter(t *testing.T) {
	for _, c := range []struct {
		name   string
		system fakeAdapterSystem
		steps  []string
		held   bool
	}{
		{"an adapter Windows knows is taken as it is", fakeAdapterSystem{}, []string{"create"}, false},
		{"one disabled or under another id is made anew", fakeAdapterSystem{spoiled: true}, []string{"create", "remove", "create"}, false},
		{"one that cannot be created is made anew", fakeAdapterSystem{spoiled: true, refuse: errors.New("timed out")}, []string{"create", "remove", "create"}, false},
		{"another process's is left alone", fakeAdapterSystem{spoiled: true, refuse: errAdapterHeld}, []string{"create"}, true},
		{"one another process made right meanwhile is left alone", fakeAdapterSystem{spoiled: true, takenOver: true}, []string{"create", "create"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			adapter, err := makeAdapter(&c.system)
			if errors.Is(err, errAdapterHeld) != c.held || (err == nil) == c.held {
				t.Fatalf("err = %v, want held = %t", err, c.held)
			}
			if !slices.Equal(c.system.steps, c.steps) {
				t.Errorf("steps = %v, want %v", c.system.steps, c.steps)
			}
			if !c.held && !adapter.Usable() {
				t.Error("the adapter made is not usable")
			}
		})
	}
}

func TestAdapterKeeper_ASessionAfterWindowsSpoiledTheAdapterGetsANewOne(t *testing.T) {
	var gate adapterGate
	system := &fakeAdapterSystem{}
	k := startAdapterKeeper(&gate, func() (keptAdapter, error) { return makeAdapter(system) })
	<-k.done
	system.spoiled = true
	if err := k.ensure(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"create", "create", "remove", "create"}; !slices.Equal(system.steps, want) {
		t.Fatalf("steps = %v, want %v", system.steps, want)
	}
	if !k.adapter.Usable() {
		t.Fatal("the session starts on the spoiled adapter")
	}
	k.close()
}

func TestMakeAdapter_ACreateThatFailsBesideARunningAdapterRemovesNothing(t *testing.T) {
	refused := errors.New("wintun.dll does not load")
	system := &fakeAdapterSystem{refuse: refused}
	if _, err := makeAdapter(system); !errors.Is(err, refused) {
		t.Fatalf("err = %v, want %v", err, refused)
	}
	if slices.Contains(system.steps, "remove") {
		t.Errorf("steps = %v: another process's adapter was removed", system.steps)
	}
}
