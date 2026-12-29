//go:build !no_mihomo

package core

import (
	"fmt"
	"maps"
	"net"
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	mihomoCfg "github.com/metacubex/mihomo/config"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// silentServers are servers that take a connection and say nothing: each
// connection comes out of the channel.
func silentServers(t *testing.T, count int) (links []string, asked <-chan connectionTo) {
	t.Helper()
	connections := make(chan connectionTo, 1024)
	for server := range count {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				connections <- connectionTo{connection, server}
			}
		}()
		links = append(links, fmt.Sprintf("socks5://%s#%d", listener.Addr(), server))
	}
	return links, connections
}

type connectionTo struct {
	net.Conn
	server int
}

// poolsOf is the config of a session over links whose rules name a group of
// the same servers too, with its checks made each second, and nothing started.
func poolsOf(t *testing.T, links []string) *mihomoRun {
	t.Helper()
	run := poolsToClose(t, links)
	t.Cleanup(func() { closeMihomoOutbounds(run.config.Proxies, run.config.Providers) })
	return run
}

func poolsToClose(t *testing.T, links []string) *mihomoRun {
	t.Helper()
	mihomoTestHome(t)
	prof := routing.Profile{Targets: &routing.Targets{Version: routing.TargetsVersion}}
	group := routing.TargetGroup{ID: "group"}
	for i, link := range links {
		id := fmt.Sprintf("s%d", i)
		prof.Targets.Servers = append(prof.Targets.Servers, routing.TargetServer{ID: id, Link: link})
		group.Servers = append(group.Servers, id)
	}
	prof.Targets.Groups = []routing.TargetGroup{group}
	prof.Tiers = []routing.Tier{{Routes: []routing.Route{{To: group.ID, Match: []string{"domain:site.example"}}}}}
	run := newMihomoRun(&engineSession{links: links})
	run.home = mihomoHomeDir
	var err error
	run.raw, err = mihomoconfig.BuildRawConfig(links, mihomoconfig.Inbound{MixedPort: 1},
		mihomoconfig.Options{ProbeURL: "http://probe.test/"}, prof)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range run.raw.ProxyGroup {
		group["interval"] = 1
	}
	if run.config, err = run.parse(); err != nil {
		t.Fatal(err)
	}
	return run
}

// All the members are asked while none of them has answered, and each once,
// with the pool of a rule beside them.
func TestMihomoPool_AsksAllItsMembersAtOnce(t *testing.T) {
	const members = 50
	all := func(t *testing.T, asked <-chan connectionTo) {
		t.Helper()
		held := map[int]net.Conn{}
		inTime := time.After(4 * time.Second) // under the five of a check
		for len(held) < members {
			select {
			case connection := <-asked:
				if held[connection.server] != nil {
					t.Fatalf("member %d is asked twice in a round, after %d of them", connection.server, len(held))
				}
				held[connection.server] = connection
			case <-inTime:
				t.Fatalf("%d of %d members are asked at once", len(held), members)
			}
		}
		for _, connection := range held {
			_ = connection.Close()
		}
	}
	for name, begin := range map[string]func(group *outboundgroup.URLTest, run *mihomoRun){
		"at a start": func(_ *outboundgroup.URLTest, run *mihomoRun) {
			_ = run.config.Providers[mihomoconfig.GroupTag].Initial()
		},
		// What the group itself calls after a refused dial.
		"as a dial fails": func(group *outboundgroup.URLTest, _ *mihomoRun) {
			go group.Providers()[0].HealthCheck()
		},
	} {
		t.Run(name, func(t *testing.T) {
			links, asked := silentServers(t, members)
			run := poolsOf(t, links)
			group := run.config.Proxies[mihomoconfig.GroupTag].Adapter().(*outboundgroup.URLTest)
			begin(group, run)
			all(t, asked)
			if name != "at a start" {
				return
			}
			// A pool in use goes on being checked.
			inUse := time.NewTicker(50 * time.Millisecond)
			defer inUse.Stop()
			go func() {
				for {
					select {
					case <-inUse.C:
						group.Touch() // as each of its flows does
					case <-t.Context().Done():
						return
					}
				}
			}()
			all(t, asked)
		})
	}
}

// The main pool's fifty come first, whatever the memory, and the pool of a rule
// gets what is over.
func TestMihomoPool_AsksNoMoreAtOnceThanTheMemoryAllows(t *testing.T) {
	was := checksAtOnce
	t.Cleanup(func() { checksAtOnce = was })
	links, _ := silentServers(t, 50)
	for allowed, ofARule := range map[int]int{8: 1, 80: 3, 100: 5} {
		checksAtOnce = func(int) int { return allowed }
		run := poolsOf(t, links)
		for _, group := range run.raw.ProxyGroup {
			want := ofARule
			if group["name"] == mihomoconfig.GroupTag {
				want = 5
			}
			pool := run.config.Providers[group["name"].(string)].(*poolProvider)
			members := 0
			for _, part := range pool.parts {
				members += part.Count()
			}
			if len(pool.parts) != want || members != len(links) {
				t.Errorf("%d allowed: %s has %d parts with %d members, want %d with %d", allowed, group["name"], len(pool.parts), members, want, len(links))
			}
		}
	}
}

// A pool that is not as the core makes them fails the parse, not the checks.
func TestMihomoPool_RefusesAShapeItDoesNotKnow(t *testing.T) {
	links, _ := silentServers(t, 2)
	run := poolsOf(t, links)
	other := &mihomoCfg.Config{}
	for name, spoil := range map[string]func(cfg *mihomoCfg.Config, group map[string]any){
		"as made":     func(*mihomoCfg.Config, map[string]any) {},
		"no provider": func(cfg *mihomoCfg.Config, _ map[string]any) { delete(cfg.Providers, mihomoconfig.GroupTag) },
		"another's provider": func(cfg *mihomoCfg.Config, _ map[string]any) {
			cfg.Providers[mihomoconfig.GroupTag] = other.Providers["default"]
		},
		"no group": func(cfg *mihomoCfg.Config, _ map[string]any) { delete(cfg.Proxies, mihomoconfig.GroupTag) },
		"a server for a group": func(cfg *mihomoCfg.Config, _ map[string]any) {
			cfg.Proxies[mihomoconfig.GroupTag] = cfg.Proxies["DIRECT"]
		},
		"another type":         func(_ *mihomoCfg.Config, group map[string]any) { group["type"] = "fallback" },
		"no interval":          func(_ *mihomoCfg.Config, group map[string]any) { delete(group, "interval") },
		"an interval in words": func(_ *mihomoCfg.Config, group map[string]any) { group["interval"] = "300" },
		"no page to ask for":   func(_ *mihomoCfg.Config, group map[string]any) { group["url"] = "" },
	} {
		t.Run(name, func(t *testing.T) {
			settings := *run.raw
			parsed := func() *mihomoCfg.Config {
				cfg, err := mihomoconfig.ParseRawConfig(&settings, "")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { closeMihomoOutbounds(cfg.Proxies, cfg.Providers) })
				return cfg
			}
			other = parsed()
			cfg := parsed()
			var groups []map[string]any
			for _, group := range run.raw.ProxyGroup {
				group = maps.Clone(group)
				if group["name"] == mihomoconfig.GroupTag {
					spoil(cfg, group)
				}
				groups = append(groups, group)
			}
			spoiled := newMihomoRun(run.session)
			spoiled.raw = &mihomoCfg.RawConfig{ProxyGroup: groups}
			if err := spoiled.checkAtOnce(cfg); (err == nil) != (name == "as made") {
				t.Errorf("the parse says %v", err)
			}
		})
	}
}

// A provider left open is held by mihomo's finalizer of it, and holds the whole
// session through its members.
func TestMihomoPool_LeavesNothingInMemoryOnceClosed(t *testing.T) {
	links, _ := silentServers(t, 2)
	closed := func() weak.Pointer[mihomoRun] {
		run := poolsToClose(t, links)
		closeMihomoOutbounds(run.config.Proxies, run.config.Providers)
		return weak.Make(run)
	}()
	for deadline := time.Now().Add(5 * time.Second); closed.Value() != nil; runtime.GC() {
		if time.Now().After(deadline) {
			t.Fatal("the session is still held")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
