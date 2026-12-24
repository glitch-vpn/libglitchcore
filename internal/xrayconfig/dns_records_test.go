package xrayconfig

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestApplyDNS_ForwardsOtherRecordTypes(t *testing.T) {
	res, err := BuildConfig([]string{dnsTestLink}, BalancerOptions{}, RoutingProfile{}, "warning")
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	ApplyDNS(res.Config, dnsconfig.Config{Servers: []string{"1.1.1.1"}}, routing.Profile{Mode: routing.ModeProxyAll})
	var settings, iface string
	for _, ob := range res.Config.OutboundConfigs {
		if ob.Tag != dnsOutboundTag {
			continue
		}
		if ob.Settings != nil {
			settings = string(*ob.Settings)
		}
		if ob.StreamSetting != nil && ob.StreamSetting.SocketSettings != nil {
			iface = ob.StreamSetting.SocketSettings.Interface
		}
	}
	if !strings.Contains(settings, `"hijack"`) || !strings.Contains(settings, `"direct"`) {
		t.Fatalf("dns outbound settings = %s, want A hijacked and the rest direct", settings)
	}
	var outbound xrayConf.DNSOutboundConfig
	if err := json.Unmarshal([]byte(settings), &outbound); err != nil {
		t.Fatal(err)
	}
	rule := outbound.Rules[0]
	if rule.Action != "return" || rule.RCode != mdns.RcodeNameError || rule.QType != nil ||
		rule.Domain == nil || len(*rule.Domain) != 1 || (*rule.Domain)[0] != "full:"+dnsconfig.FirefoxCanary {
		t.Fatalf("first DNS rule = %+v, want exact NXDOMAIN for the canary across record types", rule)
	}
	if !strings.HasPrefix(iface, recordDialPrefix) {
		t.Fatalf("dns outbound interface = %q, want a record-query marker", iface)
	}
	if _, err := res.Config.Build(); err != nil {
		t.Fatalf("cfg.Build: %v", err)
	}
}

func TestParseRecordResolver(t *testing.T) {
	for _, tc := range []struct {
		raw, transport, endpoint string
	}{
		{"2001:db8::53", "udp", "[2001:db8::53]:53"},
		{"tcp+local://127.0.0.1:15353", "tcp", "127.0.0.1:15353"},
		{"https://[2001:db8::53]/dns-query", "https", "[2001:db8::53]:443"},
		{"h2c://resolver.test/custom", "h2c", "resolver.test:443"},
		{"quic://resolver.test", "quic", "resolver.test:853"},
	} {
		transport, address, err := parseRecordResolver(tc.raw)
		if err != nil || transport != tc.transport || address.Host != tc.endpoint {
			t.Errorf("%s resolver parsed as %s %v, err %v", tc.raw, transport, address, err)
		}
	}
}

func TestALostRecordQueryIsSentAgain(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	go func() {
		wire := make([]byte, 512)
		_, _, _ = socket.ReadFrom(wire) // lost
		n, from, err := socket.ReadFrom(wire)
		query := new(mdns.Msg)
		if err != nil || query.Unpack(wire[:n]) != nil {
			return
		}
		reply, _ := new(mdns.Msg).SetReply(query).Pack()
		_, _ = socket.WriteTo(reply, from)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	query := new(mdns.Msg).SetQuestion("front.test.", mdns.TypeHTTPS)
	reply, err := exchangeRecordOver(ctx, (&net.Dialer{}).DialContext, "udp", &url.URL{Host: socket.LocalAddr().String()}, query)
	if err != nil || reply.Id != query.Id {
		t.Errorf("reply %v, %v", reply, err)
	}
}
