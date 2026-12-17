//go:build windows && !service

package core

import (
	"encoding/json"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// proxyStandIn is an engine that only runs or does not.
type proxyStandIn struct{ running atomic.Bool }

func (*proxyStandIn) ID() string { return "proxy-stand-in" }

func (e *proxyStandIn) Start(*CoreController, EngineStartRequest) int32 {
	e.running.Store(true)
	return glitchCoreResultSuccess
}

func (e *proxyStandIn) Stop(*CoreController) int32 {
	e.running.Store(false)
	return glitchCoreResultSuccess
}

func (e *proxyStandIn) IsRunning(*CoreController) int32 {
	if e.running.Load() {
		return glitchCoreResultSuccess
	}
	return glitchCoreResultError
}

func (*proxyStandIn) Traffic(*CoreController) (uint64, uint64, bool) { return 0, 0, false }

// A proxy session runs in the app's process, so the service sees neither its
// start nor its end: the client refuses a hold over one, and ends the service's
// when one takes over from a tunnel.
func TestReplaceHoldAndAProxySessionOfThisProcess(t *testing.T) {
	var asked []string
	previousDial, previousIPC := dialServiceCommand, useServiceIPC
	t.Cleanup(func() { dialServiceCommand, useServiceIPC = previousDial, previousIPC })
	useServiceIPC = true
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		server, client := net.Pipe()
		go func() {
			defer server.Close()
			var command struct {
				Action  string
				Payload struct{ Request string }
			}
			if json.NewDecoder(server).Decode(&command) == nil {
				asked = append(asked, command.Action+" "+command.Payload.Request)
				_, _ = server.Write([]byte(`{"ok":true,"data":{"result":0}}` + "\n"))
			}
		}()
		return client, 4242, nil
	}
	x := &CoreController{}
	replaceController(t, x)
	proxy := &proxyStandIn{}
	registerEngine(proxy)
	t.Cleanup(func() { delete(engineRegistry, proxy.ID()) })
	start := func() {
		if code := x.engineStart(proxy.ID(), EngineStartRequest{Opts: map[string]string{"proxyPort": "1080"}}); code != glitchCoreResultSuccess {
			t.Fatalf("proxy start = %d", code)
		}
	}

	start()
	if code := SetTrafficBlock(`{"holdSeconds":10}`); code != trafficBlockNoService || len(asked) != 0 {
		t.Fatalf("a hold over a proxy session = %d, the service was asked %v", code, asked)
	}
	proxy.running.Store(false)

	if code := SetTrafficBlock(`{"holdSeconds":10}`); code != ResultSuccess {
		t.Fatalf("hold = %d", code)
	}
	start()
	start()
	want := []string{`set_traffic_block {"holdSeconds":10}`, `set_traffic_block {"holdSeconds":0}`}
	if !slices.Equal(asked, want) {
		t.Fatalf("the service was asked %v, want %v", asked, want)
	}
}
