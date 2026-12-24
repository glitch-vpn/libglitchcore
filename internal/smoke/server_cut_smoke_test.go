//go:build integration && !no_xray

package smoke

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

// A server that carries only the first packets of a connection reads down, and
// up again with the first download it carries.
func TestSmoke_XrayServerThatCutsConnectionsReadsDown(t *testing.T) {
	core.Initialize()
	events := captureEvents(t)
	relay, accepted := startFreezeRelay(t, startVlessServer(t))
	carries := make(chan struct{})
	go func() {
		for {
			select {
			case conn := <-accepted:
				select {
				case <-carries:
				default:
					conn.passes.Store(25)
				}
			case <-t.Context().Done():
				return
			}
		}
	}()
	probe, _ := probeSite(t)
	small := echoBody(t, strings.Repeat("x", 30<<10)).URL
	large := echoBody(t, strings.Repeat("x", trafficBodyBytes)).URL
	port := startEngineInProxyMode(t, "xray", fmt.Sprintf("vless://%s@%s?security=none&type=tcp#Cut", testUUID, relay), map[string]string{
		"probeUrl": probe.URL, "resolveExternalIp": "0", "livenessProbeTimeoutSec": "2", "livenessSilenceSec": "1",
	}, nil)
	events.waitFor(t, core.EngineConnected, 30*time.Second)
	core.StartStats(200 * time.Millisecond)
	t.Cleanup(func() { core.StopStats() })
	for range 3 {
		fetchThroughSocks(t, port, small)
	}
	linkUp := func(want bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if stats, _ := events.last(core.StatsEvent); strings.Contains(stats, fmt.Sprintf(`"linkUp":%t`, want)) {
				return
			}
		}
		t.Fatalf("linkUp did not become %t", want)
	}
	linkUp(true)
	linkUp(false)
	close(carries)
	fetchThroughSocks(t, port, large)
	linkUp(true)
}
