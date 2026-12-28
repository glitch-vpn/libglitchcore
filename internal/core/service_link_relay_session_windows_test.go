//go:build service && windows && !no_mihomo

package core

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

// tunnelToAServer is an engine whose tunnel leads to address.
type tunnelToAServer struct {
	idleRun
	link, address string
}

func (r tunnelToAServer) dialServer(link string) (tunnelDialFunc, func()) {
	if link != r.link {
		return nil, nil
	}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, r.address)
	}, func() {}
}

func TestTheServiceCarriesARelayToTheSessionsServerThroughTheSession(t *testing.T) {
	for name, block := range map[string]bool{"with the block": true, "without it": false} {
		t.Run(name, func(t *testing.T) {
			rig, server := newPassRig(t), newQuietServer(t)
			trafficBlock.on = block
			used := wireGuardINI("k", "p", "192.0.2.1")
			rig.ctl.current.Store(&engineSession{x: rig.ctl, engine: "mihomo", links: []string{used}, run: tunnelToAServer{link: used, address: server.address}})
			caller := pipeCaller{user: rig.user}
			client, info := rig.openRelay(t, caller, used)
			if info.Engine != "mihomo" {
				t.Errorf("opened on %q", info.Engine)
			}
			download(t, info)
			select {
			case conn := <-server.taken:
				defer conn.Close()
			case <-time.After(5 * time.Second):
				t.Fatal("nothing went through the session")
			}
			for link, want := range map[string]owntraffic.Failure{
				wireGuardINI("k", "p", "192.0.2.2"): owntraffic.Unavailable,     // the session's keys
				wireGuardINI("k", "q", "192.0.2.3"): owntraffic.NoEligibleRoute, // the caller's to open
			} {
				if resp := rig.connect(t, caller).send(t, askForRelay(link)); resp.OK || resp.Error != string(want) {
					t.Errorf("answered %+v, want %s", resp, want)
				}
			}
			endPings() // as a start does
			client.waitClosed(t)
			requireRelayGone(t, info)
		})
	}
	t.Run("with the user unreadable", func(t *testing.T) {
		rig := newPassRig(t)
		rig.service.access.trafficHidden = true
		if resp := rig.connect(t, pipeCaller{user: rig.user}).send(t, askForRelay(wireGuardINI("k", "p", "192.0.2.1"))); resp.OK || resp.Error != string(owntraffic.Unavailable) {
			t.Errorf("answered %+v", resp)
		}
	})
	t.Run("while one starts", func(t *testing.T) {
		rig := newPassRig(t)
		rig.ctl.starts.begin(engineStart{engine: "mihomo"})
		if resp := rig.connect(t, pipeCaller{user: rig.user}).send(t, askForRelay(wireGuardINI("k", "p", "192.0.2.1"))); resp.OK || resp.Error != string(owntraffic.Unavailable) {
			t.Errorf("answered %+v", resp)
		}
		if !noLinkRelay() {
			t.Error("a refused relay left something")
		}
	})
}
