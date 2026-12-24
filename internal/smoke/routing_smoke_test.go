//go:build integration

package smoke

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// Rules a start cannot carry intact fail it on every engine, before anything
// is armed: malformed tiers, the CSV rule keys, and a comma in a domain value,
// which would split a mihomo rule line and re-target it, a geo code no engine
// can look up, and a keyword xray would read as another matcher.
func TestSmoke_RulesItCannotCarryFailStart(t *testing.T) {
	core.Initialize()

	upstream := startVlessServer(t)
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Refused", testUUID, upstream)
	cases := []struct {
		name, key, value, want string
	}{
		{"malformed tiers", "routingTiers", `{"not":"an array"}`, "routingTiers"},
		{"legacy key", "directRules", "geoip:ru", "directRules"},
		{"domain comma", "routingTiers", `[{"block":["domain:example.com,DIRECT"]}]`, "cannot contain a comma"},
		{"geoip code", "routingTiers", `[{"direct":["geoip:рф"]}]`, "invalid geoip code"},
		{"geosite code", "routingTiers", `[{"direct":["geosite:a,b"]}]`, "invalid geosite code"},
		{"keyword like a matcher", "routingTiers", `[{"block":["keyword:domain:example.com"]}]`, "another matcher"},
	}
	for _, engine := range smokeEngines {
		for _, c := range cases {
			t.Run(engine+"/"+c.name, func(t *testing.T) {
				ev := captureEvents(t)
				res := core.EngineStart(engine, core.EngineStartRequest{
					Config: link,
					DNS:    "1.1.1.1",
					Opts:   map[string]string{"proxyPort": strconv.Itoa(freePort(t)), c.key: c.value},
				})
				if res != core.ResultError {
					stopEngine(t, engine)
					t.Fatalf("EngineStart = %d, want error", res)
				}
				if msg := ev.waitFor(t, core.EngineError, 5*time.Second); !strings.Contains(msg, c.want) {
					t.Fatalf("EngineError = %q, want it to name %q", msg, c.want)
				}
			})
		}
	}
}

// A block by address takes a site a program names to the proxy, once the
// start's domainStrategy has names looked up; mihomo has no ipondemand.
func TestSmoke_BlockByAddressTakesANamedSite(t *testing.T) {
	core.Initialize()
	upstream := startVlessServer(t)
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Named", testUUID, upstream)
	echo := echoBody(t, "reached")
	dns := &dnsconfig.Config{Hosts: map[string][]string{"blocked.test": {"194.0.0.7"}}}
	opts := map[string]string{
		"routingTiers":      `[{"block":["194.0.0.0/8"]}]`,
		"domainStrategy":    "ipifnonmatch",
		"probeUrl":          echo.URL,
		"resolveExternalIp": "0",
	}
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			ev := captureEvents(t)
			proxy := startEngineInProxyMode(t, engine, link, opts, dns)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
			// Go's client leaves the name to the proxy.
			through := &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", proxy)})}
			client := &http.Client{Transport: through, Timeout: 10 * time.Second}
			answer, err := client.Get(echo.URL)
			if err != nil {
				t.Fatalf("an address outside the block: %v", err)
			}
			_ = answer.Body.Close()
			began := time.Now()
			if answer, err := client.Get("http://blocked.test/"); err == nil {
				_ = answer.Body.Close()
				t.Fatalf("the blocked site answered %s", answer.Status)
			}
			if took := time.Since(began); took > 3*time.Second {
				t.Fatalf("the blocked site was refused after %s, so it was dialed", took)
			}
		})
	}
	if slices.Contains(smokeEngines, "mihomo") {
		ev := captureEvents(t)
		opts["domainStrategy"] = "ipondemand"
		startEngineInProxyMode(t, "mihomo", link, opts, dns)
		if msg := ev.waitFor(t, core.EngineError, 10*time.Second); !strings.Contains(msg, "invalid domainStrategy") {
			t.Fatalf("EngineError = %q, want invalid domainStrategy", msg)
		}
	}
}
