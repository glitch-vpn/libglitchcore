//go:build android && cmfa && !no_mihomo

package core

import (
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	mihomoDNS "github.com/metacubex/mihomo/dns"
)

// Under cmfa, mihomo's system resolver is empty unless UpdateSystemDNS is fed.
func seedMihomoSystemDNS(servers []string) {
	if len(servers) == 0 {
		servers = mihomoconfig.DefaultServerResolvers("android")
	}
	mihomoDNS.UpdateSystemDNS(servers)
}
