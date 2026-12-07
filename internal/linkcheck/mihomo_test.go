//go:build !no_mihomo

package linkcheck

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	_ "github.com/metacubex/mihomo/hub/executor" // Provides config.ParseRawConfig's temporaryUpdateGeneral.
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/miekg/dns"
)

func TestMihomoStartParity(t *testing.T) {
	testStartParity(t, "mihomo", buildMihomoStart)
}

func TestMihomoLaterHopParity(t *testing.T) {
	first, resolver := startChainDNS(t)
	testLaterHopParity(t, func(r Result) linkverdict.Verdict { return r.Mihomo }, func(link, fingerprint string) error {
		return buildMihomoStartProfile(chainPoolLink, fingerprint, resolver, chainProfile(first, link))
	})
}

func startChainDNS(t *testing.T) (first, resolver string) {
	t.Helper()
	const target = "192.0.2.53:53"
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	// Answer through the first hop so named UDP endpoints can build offline.
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			answerChainDNS(t, conn, target)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return "socks5://" + listener.Addr().String(), target
}

func answerChainDNS(t *testing.T, conn net.Conn, target string) {
	t.Helper()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	addr, cmd, _, err := socks5.ServerHandshake(conn, nil)
	if err != nil || cmd != socks5.CmdConnect || addr.String() != target {
		t.Errorf("chain DNS CONNECT to %v: command %v, error %v", addr, cmd, err)
		return
	}
	d := &dns.Conn{Conn: conn}
	req, err := d.ReadMsg()
	if err != nil || len(req.Question) != 1 {
		t.Errorf("chain DNS query: %v, %v", req, err)
		return
	}
	reply := new(dns.Msg).SetReply(req)
	reply.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.IPv4(192, 0, 2, 60),
	}}
	if err := d.WriteMsg(reply); err != nil {
		t.Error(err)
	}
}

func buildMihomoStart(link, fingerprint string) error {
	return buildMihomoStartProfile(link, fingerprint, "", routing.Profile{})
}

func buildMihomoStartProfile(link, fingerprint, resolver string, profile routing.Profile) error {
	cfg, err := mihomoconfig.BuildConfig([]string{link}, mihomoconfig.Inbound{MixedPort: 1080},
		mihomoconfig.Options{Fingerprint: strings.TrimSpace(fingerprint), HopResolver: resolver}, profile)
	if err != nil {
		return err
	}
	for _, proxy := range cfg.Proxies {
		_ = proxy.Close()
	}
	return nil
}

func BenchmarkCheckMihomo(b *testing.B) {
	benchmarkCheck(b, checkMihomo)
}
