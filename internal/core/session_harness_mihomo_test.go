//go:build !no_mihomo

package core

import (
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

func init() { testLaunches["mihomo"] = (*CoreController).launchMihomo }

// mihomoTeardown leaves mihomo empty after a test that gave it a config by hand.
func mihomoTeardown() {
	mihomoConfigMu.Lock()
	defer mihomoConfigMu.Unlock()
	proxies, providers := mihomoTunnel.Proxies(), mihomoTunnel.Providers()
	emptyMihomo()
	closeMihomoOutbounds(proxies, providers)
	statistic.DefaultManager.Range(func(t statistic.Tracker) bool {
		_ = t.Close()
		return true
	})
}
