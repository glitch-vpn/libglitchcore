//go:build !no_mihomo

package core

import (
	"io"
	"slices"
	"sync"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// Liveness can reload mihomo while a start or stop holding coreMutex waits for it.
var mihomoConfigMu sync.RWMutex

func mihomoProxy(name string) (C.Proxy, bool) {
	mihomoConfigMu.RLock()
	defer mihomoConfigMu.RUnlock()
	proxy, ok := mihomoTunnel.Proxies()[name]
	return proxy, ok
}

// resetConnections has every flow to a server dialed anew, through outbounds
// made anew. The flows that go direct stay.
func (r *mihomoRun) resetConnections() {
	mihomoConfigMu.Lock()
	defer mihomoConfigMu.Unlock()
	if r.session.over.Load() {
		return
	}
	cfg, err := r.parse()
	if err != nil {
		logfmt.Warnf("[mihomo] cannot rebuild server connections: %v", err)
		return
	}
	detachProxyInbound(cfg)
	mihomoTunnel.OnSuspend()
	closeMihomoProxies()
	r.flows.endServersBefore(r.configs)
	resolvers := []resolver.Resolver{resolver.DefaultResolver, resolver.ProxyServerHostResolver, resolver.DirectHostResolver}
	for i, old := range resolvers {
		if old != nil && !slices.Contains(resolvers[:i], old) {
			old.ResetConnection()
		}
	}
	r.apply(cfg, false)
}

func closeMihomoProxies() {
	for _, provider := range mihomoTunnel.Providers() {
		if closer, ok := provider.(io.Closer); ok {
			_ = closer.Close()
		}
	}
	for _, proxy := range mihomoTunnel.Proxies() {
		_ = proxy.Close()
	}
}

// closeMihomoConnections closes every flow mihomo carries, whoever's.
func closeMihomoConnections() {
	statistic.DefaultManager.Range(func(t statistic.Tracker) bool {
		_ = t.Close()
		return true
	})
}
