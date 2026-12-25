//go:build !no_mihomo

package core

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func wireGuardINI(private, public, host string) string {
	key := func(letter string) string {
		return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(letter, 32)))
	}
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:51820", key(private), key(public), host)
}

// poolRun is an engine that dials through the servers of its pool.
type poolRun struct {
	idleRun
	pool []string
}

var errDialled = errors.New("dialled")

func (r poolRun) dialServer(link string) (tunnelDialFunc, func()) {
	if !slices.Contains(r.pool, link) {
		return nil, nil
	}
	return func(context.Context, string, string) (net.Conn, error) { return nil, errDialled }, func() {}
}

func TestTheKeysOfTheSessionAreItsAlone(t *testing.T) {
	const plain = "trojan://pw@192.0.2.5:443"
	used, elsewhere := wireGuardINI("k", "p", "192.0.2.1"), wireGuardINI("k", "p", "192.0.2.2")
	other, target, laterHop := wireGuardINI("k", "q", "192.0.2.3"), wireGuardINI("t", "p", "192.0.2.4"), wireGuardINI("h", "p", "192.0.2.6")
	const opened, through, left = "opened", "through the session", "left out"
	verdicts := func(ctl *CoreController) (got []string) {
		replaceController(t, ctl)
		for _, link := range []string{used, elsewhere, other, target, laterHop, plain} {
			switch admitted, err := admitPing(context.Background(), link+"\n"); {
			case errors.Is(err, pinger.ErrNotMeasured):
				got = append(got, left)
			case admitted != nil && admitted.Through != nil:
				if _, err := admitted.Through.Dial(context.Background(), "tcp", ""); err != errDialled || admitted.Through.Engine != "mihomo" {
					t.Errorf("%+v, %v", admitted.Through, err)
				}
				admitted.Done()
				got = append(got, through)
			default:
				if admitted != nil {
					admitted.Done()
				}
				got = append(got, opened)
			}
		}
		if tunnelPings.count != 0 {
			t.Errorf("%d pings are still counted", tunnelPings.count)
		}
		return got
	}
	expect := func(when string, got []string, want ...string) {
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}

	expect("no session", verdicts(&CoreController{}), opened, opened, opened, opened, opened, opened)

	connected := &CoreController{}
	links := []string{plain, used}
	session := &engineSession{x: connected, engine: "mihomo", links: links, run: poolRun{pool: links}}
	session.opts.routing = routing.Profile{
		Targets: &routing.Targets{
			Servers: []routing.TargetServer{{ID: "home", Link: target}, {ID: "relay", Link: plain}, {ID: "later", Link: laterHop}},
			Chains:  []routing.TargetChain{{ID: "chain", Hops: []string{"relay", "later"}}},
		},
		Tiers: []routing.Tier{{Routes: []routing.Route{{To: "home"}, {To: "chain"}}}},
	}
	connected.current.Store(session)
	expect("connected", verdicts(connected), through, left, opened, left, left, opened)

	starting := &CoreController{}
	starting.starts.begin(engineStart{})
	expect("a session starts", verdicts(starting), left, left, left, left, left, opened)
}

// The server knows a client by its public key, which these two have in common.
func TestAKeyWrittenUnclampedIsTheSameClient(t *testing.T) {
	written := []byte(strings.Repeat("k", 32))
	one, err := ecdh.X25519().NewPrivateKey(written)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdh.X25519().NewPrivateKey([]byte(clamped(string(written))))
	if err != nil {
		t.Fatal(err)
	}
	if !one.PublicKey().Equal(other.PublicKey()) || one.Equal(other) {
		t.Fatal("not one client written in two ways")
	}
	ini := wireGuardINI("k", "p", "192.0.2.1")
	again := strings.Replace(ini, base64.StdEncoding.EncodeToString(written), base64.StdEncoding.EncodeToString(other.Bytes()), 1)
	if first, second := tunnelKeys(ini), tunnelKeys(again); ini == again || len(first) == 0 || !slices.Equal(first, second) {
		t.Error("two clients to the ping")
	}
}

func TestAPingGivesWayToASession(t *testing.T) {
	replaceController(t, &CoreController{})
	admitted, err := admitPing(context.Background(), wireGuardINI("k", "p", "192.0.2.1"))
	if err != nil || admitted.Void() {
		t.Fatalf("%v", err)
	}
	endPings()
	select {
	case <-admitted.Within.Done():
	case <-time.After(time.Second):
		t.Fatal("the ping goes on")
	}
	if !admitted.Void() {
		t.Error("the server is called dead")
	}
	waited := make(chan struct{})
	go func() {
		awaitTunnelPings()
		close(waited)
	}()
	select {
	case <-waited:
		t.Error("the session did not wait for the ping's tunnel to close")
	case <-time.After(50 * time.Millisecond):
	}
	admitted.Done()
	select {
	case <-waited:
	case <-time.After(time.Second):
		t.Error("the session waits for nobody")
	}
}

func TestADisconnectWhileTheKeysAreCompared(t *testing.T) {
	link := wireGuardINI("k", "k", "192.0.2.1")
	ctl := &CoreController{}
	replaceController(t, ctl)
	session := &engineSession{x: ctl}
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-done:
				return
			default:
				ctl.current.Store(session)
				ctl.current.Store(nil)
			}
		}
	}()
	defer func() { close(done); <-stopped }()
	for range 20_000 {
		if admitted, _ := admitPing(context.Background(), link); admitted != nil {
			admitted.Done()
		}
	}
}
