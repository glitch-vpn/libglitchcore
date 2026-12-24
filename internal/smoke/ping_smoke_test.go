//go:build integration

package smoke

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestSmoke_PingResultEvent(t *testing.T) {
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			events := captureEvents(t)
			echo := echoBody(t, "ping")
			upstream := startVlessServerTo(t, "", echo.Listener.Addr().String())
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp", testUUID, upstream)
			outbound := fmt.Sprintf(`[{"type":"vless","server":"127.0.0.1","port":%d,"uuid":%q}]`, upstream, testUUID)
			if engine == documentlink.Xray {
				outbound = fmt.Sprintf(`[{"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none"}}]`, upstream, testUUID)
			}
			document, err := documentlink.Encode(engine, "loopback", []byte(outbound))
			if err != nil {
				t.Fatal(err)
			}
			runID := "smoke-ping-" + engine
			request, err := json.Marshal(pinger.Request{
				Engine: engine,
				RunID:  runID,
				Links:  []string{link, "unsupported://fixture", document},
				// The VLESS server redirects the probe to the HTTP echo.
				ProbeURL: fmt.Sprintf("http://127.0.0.1:%d/ping", upstream),
			})
			if err != nil {
				t.Fatal(err)
			}
			reply, err := core.MeasurePingsJSON(request)
			if err != nil {
				t.Fatal(err)
			}
			var results []pinger.Result
			if err := json.Unmarshal(reply, &results); err != nil {
				t.Fatal(err)
			}
			if len(results) != 3 || !results[0].Alive || results[0].Engine != engine || results[1].Alive || results[1].Error == "" {
				t.Fatalf("expected a live VLESS probe and two refused links, got %+v", results)
			}
			if got := results[2]; got.Alive || got.Engine != engine || !strings.HasSuffix(got.Error, ": outbound document is not supported") {
				t.Fatalf("expected a plain refusal for the document, got %+v", got)
			}
			messages := events.all(305)
			if len(messages) != len(results) {
				t.Fatalf("event 305 returned %d messages for %d results: %v", len(messages), len(results), messages)
			}
			seen := make([]bool, len(results))
			for _, message := range messages {
				var event struct {
					RunID string `json:"runId"`
					pinger.Result
				}
				decoder := json.NewDecoder(strings.NewReader(message))
				decoder.DisallowUnknownFields()
				if err := decoder.Decode(&event); err != nil {
					t.Fatalf("PingResultEvent JSON: %v", err)
				}
				index := event.Index
				if event.RunID != runID || index < 0 || index >= len(results) || seen[index] || results[index] != event.Result {
					t.Fatalf("unexpected PingResultEvent %s for batch %+v", message, results)
				}
				seen[index] = true
			}
		})
	}
}
