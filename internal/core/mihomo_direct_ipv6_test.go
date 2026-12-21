//go:build !no_mihomo && !no_xray && (with_gvisor || with_tun2socks)

package core

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/sniffer"
	snifferType "github.com/metacubex/mihomo/constant/sniffer"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func mihomoDirectNameIPv6Session(t *testing.T, bridged bool) *engineSession {
	t.Helper()
	profile := routing.Profile{Mode: routing.ModeProxyAll, Tiers: []routing.Tier{{Direct: []string{"domain:direct.test"}}}}
	run := startMihomoIPv6TestRun(t, bridged, profile, nil)
	resolveMihomoIPv6TestName(t, "direct.test.")
	return run.session
}

func startMihomoIPv6TestRun(t *testing.T, bridged bool, profile routing.Profile, directServers []string) *mihomoRun {
	t.Helper()
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	dns := dnsconfig.Config{
		Mode:          dnsconfig.ModeNormal,
		DirectServers: directServers,
		Hosts: map[string][]string{
			"n.test":      {testDestination.String()},
			"direct.test": {testDestination.String()},
			"proxy.test":  {testDestination.String()},
		},
	}
	inbound := mihomoTunnelInbound(&dns, true)
	if bridged {
		inbound = mihomoconfig.Inbound{Bridge: true, Interface: "test-uplink", DNS: dns}
	}
	previous := localCarriesIPv6
	localCarriesIPv6 = func(_ netip.Addr, name string) bool {
		if name != inbound.Interface {
			t.Errorf("checked interface %q, want %q", name, inbound.Interface)
		}
		return false
	}
	t.Cleanup(func() { localCarriesIPv6 = previous })

	current := new(CoreController).standIn("mihomo", 0)
	current.opts.routing = profile
	current.links = []string{vlessTestLink}
	raw, err := mihomoconfig.BuildRawConfig(current.links, inbound, mihomoconfig.Options{}, profile)
	if err != nil {
		t.Fatal(err)
	}
	run := newMihomoRun(current)
	run.inbound, run.raw, run.home = inbound, raw, mihomoHomeDir
	mihomoParseMu.Lock()
	run.config, err = run.parse()
	mihomoParseMu.Unlock()
	if err != nil {
		run.endLife()
		t.Fatal(err)
	}
	run.begin(nil)
	t.Cleanup(run.close)
	current.configureIPResolve(run.watches().echo)
	t.Cleanup(current.stopIPResolve)
	current.exitIPv6.Store(exitIPv6Carried)
	return run
}

func TestMihomoIPv6LiteralRuleVeto(t *testing.T) {
	address := []string{testDestination.String() + "/128"}
	for _, tc := range []struct {
		name string
		rule routing.Tier
	}{
		{"proxy", routing.Tier{Proxy: address}},
		{"block", routing.Tier{Block: address}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := routing.Profile{Mode: routing.ModeProxyAll, Tiers: []routing.Tier{
				{Direct: []string{"domain:n.test"}},
				tc.rule,
			}}
			run := startMihomoIPv6TestRun(t, false, profile, nil)
			resolveMihomoIPv6TestName(t, "n.test.")
			dst := netip.AddrPortFrom(testDestination, 443)
			if direct, known := run.ipv6Answers.lookup(dst); direct || !known {
				t.Errorf("explicit %s address rule: direct=%v known=%v, want false, true", tc.name, direct, known)
			}
			if got := run.session.admitTCPFlow(dst); got != tcpAdmit {
				t.Errorf("SYN to %s: verdict %v, want admit for mihomo to apply the rule", dst, got)
			}
		})
	}
}

func TestMihomoIPv6DirectAllExceptions(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule routing.Tier
	}{
		{"proxy", routing.Tier{Proxy: []string{"domain:n.test"}}},
		{"block", routing.Tier{Block: []string{"keyword:n.test"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := routing.Profile{Mode: routing.ModeDirectAll, Tiers: []routing.Tier{tc.rule}}
			run := startMihomoIPv6TestRun(t, false, profile, nil)
			resolveMihomoIPv6TestName(t, "n.test.")
			if got := run.session.admitTCPFlow(netip.AddrPortFrom(testDestination, 443)); got != tcpAdmit {
				t.Fatalf("direct-all with a %s name: verdict %v, want admit", tc.name, got)
			}
		})
	}
}

func TestMihomoIPv6SnifferPorts(t *testing.T) {
	profile := routing.Profile{Tiers: []routing.Tier{{Direct: []string{"domain:n.test"}}}}
	run := startMihomoIPv6TestRun(t, false, profile, nil)
	resolveMihomoIPv6TestName(t, "n.test.")
	config := run.config.Sniffer.Sniffers
	http, err := sniffer.NewHTTPSniffer(config[snifferType.HTTP])
	if err != nil {
		t.Fatal(err)
	}
	tls, err := sniffer.NewTLSSniffer(config[snifferType.TLS])
	if err != nil {
		t.Fatal(err)
	}
	lookup := run.directIPv6AnswerLookup()
	for _, port := range []uint16{80, 443, 8079, 8080, 8443, 8880, 8881} {
		want := http.SupportPort(port) || tls.SupportPort(port)
		direct, known := lookup(netip.AddrPortFrom(testDestination, port))
		if direct != want || known != want {
			t.Errorf("port %d: direct=%v known=%v, mihomo sniffs TCP=%v", port, direct, known, want)
		}
	}
}

func TestMihomoIPv6ObserverLifetime(t *testing.T) {
	profile := routing.Profile{Tiers: []routing.Tier{{Direct: []string{"domain:n.test"}}}}
	run := startMihomoIPv6TestRun(t, false, profile, nil)
	dst := netip.AddrPortFrom(testDestination, 443)
	resolveMihomoIPv6TestName(t, "n.test.")
	previous := run.config
	run.resetConnections()
	if run.config == previous {
		t.Fatal("reset did not install a fresh config")
	}
	if got := run.session.admitTCPFlow(dst); got != tcpReset {
		t.Fatalf("direct answer lost across reset: verdict %v", got)
	}
	resolveMihomoIPv6TestName(t, "proxy.test.")
	if got := run.session.admitTCPFlow(dst); got != tcpAdmit {
		t.Fatalf("proxy answer missed after reset: verdict %v", got)
	}
	run.close()
	if resolver.DefaultService != nil {
		t.Fatal("DNS service survived teardown")
	}
	next := startMihomoIPv6TestRun(t, false, profile, nil)
	if _, known := next.directIPv6AnswerLookup()(dst); known {
		t.Fatal("new session inherited an earlier session's answer")
	}
}

func TestDirectIPv6AnswerExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var answers directIPv6Answers
		dst := netip.AddrPortFrom(testDestination, 443)
		answers.record(testDestination, 2, true)
		answers.record(testDestination, 1, false)
		if direct, known := answers.lookup(dst); direct || !known {
			t.Fatal("live proxy answer must veto the direct answer")
		}
		time.Sleep(time.Second)
		if direct, known := answers.lookup(dst); !direct || !known {
			t.Fatal("only the direct answer should still be live")
		}
		time.Sleep(time.Second)
		if direct, known := answers.lookup(dst); direct || known {
			t.Fatal("both answers should have expired")
		}
	})
}

func TestMihomoIPv6UpstreamAnswers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		bridged bool
	}{
		{"tunnel", false},
		{"bridge", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := directResolver(t, net.IPv4(127, 0, 0, 1), func(name string, qtype uint16) ([]D.RR, time.Duration) {
				return []D.RR{&D.AAAA{
					Hdr:  D.RR_Header{Name: name + ".", Rrtype: D.TypeAAAA, Class: D.ClassINET, Ttl: 30},
					AAAA: testDestination.AsSlice(),
				}}, 0
			})
			profile := routing.Profile{Tiers: []routing.Tier{{Direct: []string{"domain:upstream.test"}}}}
			run := startMihomoIPv6TestRun(t, tc.bridged, profile, []string{server})
			answer, err := resolver.ServeMsg(t.Context(), new(D.Msg).SetQuestion("upstream.test.", D.TypeAAAA))
			if err != nil || answer.Rcode != D.RcodeSuccess {
				t.Fatalf("AAAA lookup failed: %v, %v", answer, err)
			}
			dst := netip.AddrPortFrom(testDestination, 443)
			if tc.bridged {
				// The bridge suppresses upstream AAAA. Its stack test uses Hosts.
				if len(answer.Answer) != 0 || run.session.admitTCPFlow(dst) != tcpAdmit {
					t.Fatalf("expected no upstream AAAA evidence on the bridge, got %v", answer.Answer)
				}
			} else if len(answer.Answer) != 1 || run.session.admitTCPFlow(dst) != tcpReset {
				t.Fatalf("expected a reset for the tunnel's upstream AAAA, got %v", answer.Answer)
			}
		})
	}
}

func resolveMihomoIPv6TestName(t *testing.T, name string) {
	t.Helper()
	query, err := new(D.Msg).SetQuestion(name, D.TypeAAAA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := resolver.RelayDnsPacket(context.Background(), query, make([]byte, resolver.SafeDnsPacketSize))
	if err != nil {
		t.Fatal(err)
	}
	var answer D.Msg
	if err := answer.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	if len(answer.Answer) != 1 {
		t.Fatalf("AAAA response for %s = %v", name, answer.Answer)
	}
}

func checkMihomoDirectNameIPv6Reset(t *testing.T, current *engineSession, session synSession) {
	t.Helper()
	session.send()
	if flags, answered := session.answer(time.Second); !answered || flags&tcpFlagRST == 0 || flags&tcpFlagSYN != 0 {
		t.Fatalf("direct IPv6 SYN: flags %#x, answered %t, want RST", flags, answered)
	}
	if got := current.admitTCPFlow(netip.AddrPortFrom(testDestination, 22)); got != tcpAdmit {
		t.Fatalf("IPv6 SYN on a port without name sniffing: verdict %v, want admit", got)
	}
	resolveMihomoIPv6TestName(t, "proxy.test.")
	if got := current.admitTCPFlow(netip.AddrPortFrom(testDestination, 443)); got != tcpAdmit {
		t.Fatalf("IPv6 SYN to an address shared by a proxy name: verdict %v, want admit", got)
	}
}
