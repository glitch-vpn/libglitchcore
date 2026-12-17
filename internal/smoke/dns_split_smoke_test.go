//go:build integration && !no_xray

package smoke

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// The engine resolves a direct-routed name when freedom dials it, and that
// lookup must reach directServers - not the general list. Proxy mode keeps the
// whole exchange on loopback: SOCKS in, in-process VLESS out.
func TestSmoke_DirectServersAnswerDirectNames(t *testing.T) {
	core.Initialize()
	ev := captureEvents(t)

	upstream := startVlessServer(t)
	echo := echoBody(t, "198.51.100.47")
	general := startStubDNS(t, "198.51.100.10")
	direct := startStubDNS(t, "127.0.0.1")

	core.ApplyStatusVerbosity(2)
	t.Cleanup(func() { core.ApplyStatusVerbosity(-1) })

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#DnsSplit", testUUID, upstream)
	proxyPort := startProxyEngineDNS(t, link, map[string]string{
		"routingTiers": `[{"direct":["domain:direct.test"]}]`,
		"disableIPv6":  "1",
		// The probe would otherwise resolve through the general stub and blur
		// the assertion.
		"probeUrl":          echo.URL,
		"resolveExternalIp": "0",
	}, &dnsconfig.Config{
		Mode:    dnsconfig.ModeFakeIP,
		Servers: []string{general.addr},
		// A filter is set on purpose: its exclusion server used to answer every
		// name ahead of fakedns, which both disabled fake-ip and starved the
		// direct resolvers.
		FakeIPFilter:  []string{"domain:lan"},
		DirectServers: []string{direct.addr},
	})
	ev.waitFor(t, core.EngineConnected, 30*time.Second)

	// A direct-routed hostname sent through the SOCKS inbound: xray routes it
	// direct and freedom resolves it, which is the lookup under test.
	if status, err := socksConnect(proxyPort, "direct.test", 80); err != nil {
		t.Fatalf("socks connect (status %d): %v", status, err)
	}

	// Assert the server order xray picked for the name, from its own log:
	// a loopback stub cannot receive the datagram itself, because on Windows
	// the direct outbound binds the physical NIC as its source.
	line := ev.waitForLog(t, func(msg string) bool {
		return strings.Contains(msg, "direct.test") && strings.Contains(msg, "will use DNS in order")
	}, 10*time.Second)
	if line == "" {
		t.Fatalf("xray never resolved direct.test (direct stub saw %v, general saw %v)",
			direct.asked(), general.asked())
	}
	fake, d, g := strings.Index(line, "FakeDNS"), strings.Index(line, maskedHalf(direct.addr)), strings.Index(line, maskedHalf(general.addr))
	if d < 0 || g < 0 {
		t.Fatalf("both resolvers must be offered for direct.test: %s", line)
	}
	// fakedns first keeps the app on fake IPs; the direct resolver ahead of the
	// general one is what makes a direct-routed name resolve through it.
	if fake < 0 || fake > d {
		t.Fatalf("fakedns must stay ahead of the direct resolver: %s", line)
	}
	if d > g {
		t.Fatalf("direct resolver must precede the general one: %s", line)
	}
}
