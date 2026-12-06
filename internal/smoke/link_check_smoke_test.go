//go:build integration

package smoke

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/linkcheck"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

func TestSmoke_CheckLinks(t *testing.T) {
	var caps struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal([]byte(core.Capabilities()), &caps); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(caps.Features, "linkCheck") {
		t.Fatal("capabilities lack linkCheck")
	}

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?encryption=none&security=none", testUUID, startVlessServer(t))
	request, err := json.Marshal(linkcheck.Request{Links: []string{
		link, "vless://@server.example:443",
	}})
	if err != nil {
		t.Fatal(err)
	}
	check := func() linkcheck.Response {
		t.Helper()
		var reply linkcheck.Response
		if err := json.Unmarshal([]byte(core.CheckLinks(request)), &reply); err != nil {
			t.Fatal(err)
		}
		if len(reply.Results) != 2 {
			t.Fatalf("got %d results for 2 links", len(reply.Results))
		}
		return reply
	}
	verdict := func(r linkcheck.Result, engine string) linkverdict.Verdict {
		if engine == "xray" {
			return r.Xray
		}
		return r.Mihomo
	}
	before := check()
	core.Initialize()
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			good, bad := verdict(before.Results[0], engine), verdict(before.Results[1], engine)
			if !slices.Contains(smokeEngines, engine) {
				if good.Code != linkverdict.NotInBuild || bad.Code != linkverdict.NotInBuild {
					t.Fatalf("missing engine verdicts: %+v %+v", good, bad)
				}
				return
			}
			if !good.Carried || !good.LaterHop || bad.Carried || bad.Code == "" {
				t.Fatalf("expected a chainable link and a refusal, got %+v %+v", good, bad)
			}
			if core.EngineIsRunning(engine) == core.ResultSuccess {
				t.Fatal("check started a session")
			}
			ev := captureEvents(t)
			echo := echoBody(t, "198.51.100.27")
			port := startEngineInProxyMode(t, engine, link, map[string]string{
				"probeUrl": echo.URL, "resolveExternalIp": "0",
			}, nil)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
			if during := check(); !slices.Equal(during.Results, before.Results) {
				t.Fatalf("verdict changed during a session: %+v", during)
			}
			if got, err := socksGet(fmt.Sprintf("127.0.0.1:%d", port), nil, echo.URL); err != nil || string(got) != "198.51.100.27" {
				t.Fatalf("session after check: response %q, err %v", got, err)
			}
		})
	}
}
