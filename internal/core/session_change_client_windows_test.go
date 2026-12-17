//go:build !service

package core

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"testing"
	"time"
)

// A change goes to the service only when it knows how: one from before would
// answer the option as a start over a running session and change nothing. The
// result is the service's, and so are the events, so the client adds none.
func TestSessionChange_AsksAServiceThatKnowsIt(t *testing.T) {
	codes := collectServiceCodes(t)
	linked := slices.Sorted(maps.Keys(engineRegistry))[0]
	var commands []string
	answer := func(t *testing.T, pong, start string) {
		previous, previousIPC := dialServiceCommand, useServiceIPC
		useServiceIPC, commands = true, nil
		t.Cleanup(func() { dialServiceCommand, useServiceIPC = previous, previousIPC })
		dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
			client, server := net.Pipe()
			var command struct{ Action string }
			go func() {
				defer server.Close()
				_ = json.NewDecoder(server).Decode(&command)
				commands = append(commands, command.Action)
				_, _ = io.WriteString(server, map[string]string{"ping": pong, "engine_start": start}[command.Action])
			}()
			return client, 1, nil
		}
	}
	change := func() int32 {
		return globalController.Load().engineStart(linked, EngineStartRequest{Opts: map[string]string{sessionSwapOption: "1"}})
	}
	const knows = `{"ok":true,"data":{"message":"pong","sessionSwap":true}}`
	for _, tc := range []struct {
		name, pong, start string
		want              int32
		asked             []string
	}{
		{"a service from before", `{"ok":true,"data":{"message":"pong"}}`, `{"ok":true}`, glitchCoreResultReplace, []string{"ping"}},
		{"taken", knows, `{"ok":true,"data":{"result":0}}`, glitchCoreResultSuccess, []string{"ping", "engine_start"}},
		{"refused", knows, `{"ok":true,"data":{"result":1}}`, glitchCoreResultError, []string{"ping", "engine_start"}},
		{"another tunnel", knows, `{"ok":true,"data":{"result":3}}`, glitchCoreResultReplace, []string{"ping", "engine_start"}},
		{"no answer to the change", knows, "", glitchCoreResultServiceUnavailable, []string{"ping", "engine_start"}},
		{"no answer at all", "", "", glitchCoreResultServiceUnavailable, []string{"ping"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer(t, tc.pong, tc.start)
			if got := change(); got != tc.want || !slices.Equal(commands, tc.asked) {
				t.Errorf("the answer is %d over %v, want %d over %v", got, commands, tc.want, tc.asked)
			}
		})
	}
	if got := codes(); len(got) != 0 {
		t.Errorf("the client said %v itself", fmt.Sprint(got))
	}
}
