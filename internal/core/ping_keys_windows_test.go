//go:build !no_mihomo

package core

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestTheKeysOfTheSessionAreItsAlone(t *testing.T) {
	tunnel := func(private, public, host string) string {
		key := func(letter string) string {
			return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(letter, 32)))
		}
		return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:51820\n", key(private), key(public), host)
	}
	used, elsewhere := tunnel("k", "p", "192.0.2.1"), tunnel("k", "p", "192.0.2.2")
	other, target := tunnel("k", "q", "192.0.2.3"), tunnel("t", "p", "192.0.2.4")
	inUse := func(ctl *CoreController) (links []string) {
		replaceController(t, ctl)
		for _, link := range []string{used, elsewhere, other, target, "trojan://pw@192.0.2.5:443"} {
			if usesTunnelKeys(link) {
				links = append(links, link)
			}
		}
		return links
	}
	if got := inUse(&CoreController{}); got != nil {
		t.Errorf("with no session: %q", got)
	}
	connected := &CoreController{}
	session := &engineSession{x: connected, links: []string{"trojan://pw@192.0.2.5:443", used}}
	session.opts.routing = routing.Profile{
		Targets: &routing.Targets{Servers: []routing.TargetServer{{ID: "home", Link: target}}},
		Tiers:   []routing.Tier{{Routes: []routing.Route{{To: "home"}}}},
	}
	connected.current.Store(session)
	if got := inUse(connected); !slices.Equal(got, []string{used, elsewhere, target}) {
		t.Errorf("connected: %q", got)
	}
	measuredBy(t, func(_ context.Context, req pinger.Request, _ func(pinger.Result)) {
		if !req.Skips(used) || req.Skips(other) {
			t.Error("a ping would greet the session's server, or leave out another")
		}
	})
	measurePingsHere(context.Background(), pinger.Request{}, func(pinger.Result) {})
	starting := &CoreController{}
	starting.starts.begin(engineStart{})
	if got := inUse(starting); len(got) != 4 {
		t.Errorf("while a session starts: %q", got)
	}
}

func TestADisconnectWhileTheKeysAreCompared(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	link := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n", key, key)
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
		usesTunnelKeys(link)
	}
}
