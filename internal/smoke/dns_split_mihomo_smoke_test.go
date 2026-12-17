//go:build integration && !no_mihomo

package smoke

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// In a proxy session mihomo resolves a direct-routed name on the direct
// resolvers the user named, and asks the general ones nothing for it. Its own
// defaults are public servers, which a session with no resolver of its own
// would otherwise ask.
func TestSmoke_MihomoProxyModeDirectServersAnswerDirectNames(t *testing.T) {
	core.Initialize()
	ev := captureEvents(t)

	upstream := startVlessServer(t)
	general := startStubDNS(t, "198.51.100.10")
	direct := startStubDNS(t, "127.0.0.1")

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#DnsSplit", testUUID, upstream)
	port := freePort(t)
	startEngineInProxyModeWithDNS(t, "mihomo", link, port, map[string]string{
		"routingTiers": `[{"direct":["domain:direct.test"]}]`,
		"disableIPv6":  "1",
	}, &dnsconfig.Config{
		Mode:          dnsconfig.ModeFakeIP,
		Servers:       []string{general.addr},
		DirectServers: []string{direct.addr},
	})
	ev.waitFor(t, core.EngineConnected, 30*time.Second)

	// The name goes out as a name, so the engine itself resolves it to dial it direct.
	_, _ = socksConnect(port, "direct.test", 80)

	deadline := time.Now().Add(10 * time.Second)
	for len(direct.asked()) == 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if names := direct.asked(); len(names) == 0 || names[0] != "direct.test" {
		t.Fatalf("the direct resolver was asked %v, want direct.test", names)
	}
	if names := general.asked(); len(names) != 0 {
		t.Fatalf("the general resolver was asked %v for a direct name", names)
	}
}

func startEngineInProxyModeWithDNS(t *testing.T, engine, link string, port int, opts map[string]string, dns *dnsconfig.Config) {
	t.Helper()
	all := map[string]string{
		"proxyPort":         strconv.Itoa(port),
		"geoAssetsDir":      smokeAssetDir,
		"resolveExternalIp": "0",
	}
	for k, v := range opts {
		all[k] = v
	}
	if res := core.EngineStart(engine, core.EngineStartRequest{Config: link, DNS: "1.1.1.1", DNSConfig: dns, Opts: all}); res != core.ResultSuccess {
		t.Fatalf("EngineStart %s = %d", engine, res)
	}
	t.Cleanup(func() { stopEngine(t, engine) })
}
