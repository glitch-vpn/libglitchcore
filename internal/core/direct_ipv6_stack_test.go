//go:build with_gvisor && !with_tun2socks && !no_xray && !no_mihomo

package core

import (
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
	stacks := []struct {
		name string
		open func(*testing.T, *CoreController) synSession
	}{
		{"xray", synSessionOnXrayStack},
		{"mihomo", func(t *testing.T, _ *CoreController) synSession { return nativeStackSession(t) }},
	}
	for _, stack := range stacks {
		t.Run(stack.name, func(t *testing.T) {
			judge := func(prof routing.Profile, local bool) (flags byte, answered bool) {
				localCarriesIPv6 = func(string) bool { return local }
				x := &CoreController{}
				x.ipResolve.Store(ipResolveConfig{hasRouting: true, routing: prof})
				setSingTunAdmission(x.admitTCPFlow)
				session := stack.open(t, x)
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
