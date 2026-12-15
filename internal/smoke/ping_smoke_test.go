//go:build integration

package smoke

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestSmoke_PingResultEvent(t *testing.T) {
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			events := captureEvents(t)
			echo := echoBody(t, "ping")
			upstream := startVlessServerTo(t, "", echo.Listener.Addr().String())
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp", testUUID, upstream)
			runID := "smoke-ping-" + engine
			request, err := json.Marshal(pinger.Request{
				Engine: engine,
				RunID:  runID,
				Links:  []string{link, "unsupported://fixture"},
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
			if len(results) != 2 || !results[0].Alive || results[0].Engine != engine || results[1].Alive || results[1].Error == "" {
				t.Fatalf("expected a live VLESS probe and a refused link, got %+v", results)
			}
			messages := events.all(305)
			if len(messages) != len(results) {
				t.Fatalf("event 305 returned %d messages for %d results: %v", len(messages), len(results), messages)
			}
			var seen [2]bool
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
