//go:build integration && !no_xray && !no_mihomo

package smoke

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

func TestSmoke_OwnTrafficLeaseRetiresOnSessionStart(t *testing.T) {
	core.Initialize()
	events := captureEvents(t)
	core.RegisterOwnTrafficBackend(owntraffic.Backend{
		Physical: func(context.Context) (owntraffic.Path, error) {
			return owntraffic.Path{ID: "fixture-network", Dial: (&net.Dialer{}).DialContext}, nil
		},
	})
	defer core.RegisterOwnTrafficBackend(owntraffic.Backend{})
	policy := owntraffic.Policy{Version: 1, Revision: nextOwnTrafficRevision(), Scope: "fixture", Kind: owntraffic.PhysicalDirect, LocalHost: "127.0.0.1"}
	opened := managedRelayCommand(t, "open", &policy)
	if opened.Lease == nil {
		t.Fatalf("managed relay failed: %s", opened.Reason)
	}
	defer linkrelay.Close(opened.Lease.ID)
	echo := echoBody(t, "fixture")
	if body, err := fetchThroughRelay(*opened.Lease, echo.URL); err != nil || body != "fixture" {
		t.Fatalf("managed relay = %q, %v", body, err)
	}
	port := startVlessServer(t)
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Fixture", testUUID, port)
	startEngineInProxyMode(t, "xray", link, map[string]string{"resolveExternalIp": "0"}, nil)
	events.waitFor(t, core.EngineConnected, 30*time.Second)
	if state := managedRelayCommand(t, "status", nil); state.Generation <= opened.Generation {
		t.Fatal("engine start kept the previous own-traffic generation")
	}
	if _, err := fetchThroughRelay(*opened.Lease, echo.URL); err == nil {
		t.Fatal("retired relay still carried traffic")
	}
}

// A relay is not a session: it starts no engine and posts no lifecycle, server
// or exit-address event, and a session, a stop or another start leaves it carrying.
func TestSmoke_LinkRelayRunsBesideSessions(t *testing.T) {
	core.Initialize()
	ev := captureEvents(t)
	socksServer, socksPort := startSocksServer(t)
	echo := echoBody(t, "198.51.100.62")
	echoPort := echo.Listener.Addr().(*net.TCPAddr).Port
	upstream := startVlessServer(t)
	vless := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Beside", testUUID, upstream)

	info := openRelay(t, "xray", socksLinkTo("127.0.0.1", socksPort))
	if got := core.ActiveEngineID(); got != "" {
		t.Fatalf("a relay left engine %q running", got)
	}
	if body, err := fetchThroughRelay(info, echo.URL); err != nil || body != "198.51.100.62" {
		t.Fatalf("fetch with no session = %q, %v", body, err)
	}
	if events := countSessionEvents(ev); events != 0 {
		t.Errorf("a relay posted %d session events", events)
	}

	startEngineInProxyMode(t, "xray", vless, map[string]string{"resolveExternalIp": "0"}, nil)
	ev.waitFor(t, core.EngineConnected, 30*time.Second)
	if body, err := fetchThroughRelay(info, echo.URL); err != nil || body != "198.51.100.62" {
		t.Fatalf("fetch beside a proxy-mode session = %q, %v", body, err)
	}

	stopEngine(t, "xray")
	if body, err := fetchThroughRelay(info, echo.URL); err != nil || body != "198.51.100.62" {
		t.Fatalf("fetch after the session stopped = %q, %v", body, err)
	}

	startEngineInProxyMode(t, "mihomo", socksLinkTo("127.0.0.1", socksPort), map[string]string{"resolveExternalIp": "0"}, nil)
	if body, err := fetchThroughRelay(info, echo.URL); err != nil || body != "198.51.100.62" {
		t.Fatalf("fetch beside a mihomo proxy-mode session = %q, %v", body, err)
	}
	if socksServer.reached(echoPort) < 3 {
		t.Errorf("the link's server relayed %d of the relay's fetches, want 3 or more", socksServer.reached(echoPort))
	}

	linkrelay.Close(info.ID)
	if _, err := net.DialTimeout("tcp", relayAddress(info), time.Second); err == nil {
		t.Error("the listener outlived Close")
	}
	if core.EngineIsRunning("mihomo") != core.ResultSuccess {
		t.Error("closing the relay stopped the session")
	}
}

func countSessionEvents(ev *eventLog) int {
	n := 0
	for _, code := range []int32{
		core.EngineConnecting, core.EngineConnected, core.EngineError,
		core.EngineDisconnecting, core.EngineDisconnected, core.ServerEvent, core.IPEvent,
	} {
		n += len(ev.all(code))
	}
	return n
}
