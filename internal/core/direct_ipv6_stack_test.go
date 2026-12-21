//go:build with_gvisor && !with_tun2socks && !no_xray && !no_mihomo

package core

import (
	"net/netip"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestTunStacks_ResetDirectIPv6WhenTheNetworkHasNone(t *testing.T) {
	prev := localCarriesIPv6
	t.Cleanup(func() {
		localCarriesIPv6 = prev
		setSingTunAdmission(nil)
	})
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			judge := func(prof routing.Profile, local bool) (flags byte, answered bool) {
				localCarriesIPv6 = func(netip.Addr, string) bool { return local }
				current := new(CoreController).standIn(engine, 0)
				current.configureIPResolve(ipResolveConfig{hasRouting: true, routing: prof})
				t.Cleanup(current.stopIPResolve)
				setSingTunAdmission(current.x.admitTCPFlow)
				session := tunnelSYNSession(t)
				session.send()
				return session.answer(time.Second)
			}
			flags, answered := judge(routing.Profile{Mode: routing.ModeDirectAll}, false)
			if !answered || flags&tcpFlagRST == 0 || flags&tcpFlagSYN != 0 {
				t.Fatalf("direct-all, no local IPv6: flags %#x answered %v, want a reset", flags, answered)
			}
			flags, answered = judge(routing.Profile{Mode: routing.ModeProxyAll}, false)
			if !answered || flags&tcpFlagSYN == 0 || flags&tcpFlagACK == 0 {
				t.Fatalf("proxy-all, no local IPv6: flags %#x answered %v, want SYN+ACK", flags, answered)
			}
			flags, answered = judge(routing.Profile{Mode: routing.ModeDirectAll}, true)
			if !answered || flags&tcpFlagSYN == 0 || flags&tcpFlagACK == 0 {
				t.Fatalf("direct-all, local IPv6: flags %#x answered %v, want SYN+ACK", flags, answered)
			}
		})
	}
}

func TestMihomoTunnelResetsDirectNameIPv6(t *testing.T) {
	current := mihomoDirectNameIPv6Session(t, false)
	setSingTunAdmission(current.x.admitTCPFlow)
	t.Cleanup(func() { setSingTunAdmission(nil) })
	checkMihomoDirectNameIPv6Reset(t, current, tunnelSYNSession(t))
}
