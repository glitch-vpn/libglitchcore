//go:build !no_mihomo

package core

import (
	"io"
	"slices"
	"sync"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/metacubex/mihomo/component/resolver"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener"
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

func (x *CoreController) resetMihomoConnections(mark int64, parse func() (*mihomoCfg.Config, error), apply func(*mihomoCfg.Config, bool)) {
	mihomoConfigMu.Lock()
	defer mihomoConfigMu.Unlock()
	if x.sessionGen.Load() != mark || !x.mihomoSession.runsSession(mark) {
		return
	}
	cfg, err := parse()
	if err != nil {
		logfmt.Warnf("[mihomo] cannot rebuild server connections: %v", err)
		return
	}
	mihomoTunnel.OnSuspend()
	// ApplyConfig always examines the TUN. Its equality check uses the last
	// applied settings, including the fd already owned by the listener.
	cfg.General.Tun = listener.LastTunConf
	closeMihomoProxies()
	closeMihomoConnections(false)
	resolvers := []resolver.Resolver{resolver.DefaultResolver, resolver.ProxyServerHostResolver, resolver.DirectHostResolver}
	for i, old := range resolvers {
		if old != nil && !slices.Contains(resolvers[:i], old) {
			old.ResetConnection()
		}
	}
	apply(cfg, false)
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

// all closes every tracked flow. A reset closes a flow whose leaf, chain[0],
// dials a server and leaves mihomo's own adapters open.
func closeMihomoConnections(all bool) {
	var proxies map[string]C.Proxy
	if !all {
		proxies = mihomoTunnel.Proxies()
	}
	statistic.DefaultManager.Range(func(t statistic.Tracker) bool {
		if !all && !mihomoServerFlow(proxies, t.Info().Chain) {
			return true
		}
		_ = t.Close()
		return true
	})
}

func mihomoServerFlow(proxies map[string]C.Proxy, chain C.Chain) bool {
	if len(chain) == 0 {
		return false
	}
	proxy, ok := proxies[chain[0]]
	if !ok {
		return true
	}
	return mihomoLeafClass(proxy.Type()) == mihomoLeafServer
}
