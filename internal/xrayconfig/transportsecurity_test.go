package xrayconfig

import (
	"context"
	"encoding/base64"
	"net"
	"slices"
	"strings"
	"testing"

	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"
)

// resolveAs replaces the DNS lookup behind a link's dial address; a name
// missing from answers does not resolve.
func resolveAs(t *testing.T, answers map[string]string) {
	t.Helper()
	previous := lookupIPv4
	lookupIPv4 = func(_ context.Context, host string) ([]net.IP, error) {
		if ip, ok := answers[host]; ok {
			return []net.IP{net.ParseIP(ip)}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}
	t.Cleanup(func() { lookupIPv4 = previous })
}

func TestTransportSecurity_VLESSWithoutTLSToAPublicServerIsRefused(t *testing.T) {
	resolveAs(t, nil)
	for name, link := range map[string]string{
		"public_ip":     "vless://" + testVMessUUID + "@1.2.3.4:443?type=tcp&security=none",
		"no_security":   "vless://" + testVMessUUID + "@1.2.3.4:443?type=ws&path=/x",
		"public_domain": "vless://" + testVMessUUID + "@vpn.example.org:443?type=grpc&serviceName=s",
		"public_ipv6":   "vless://" + testVMessUUID + "@[2001:4860:4860::8888]:443",
		"cgnat":         "vless://" + testVMessUUID + "@100.64.0.9:443",
		"unspecified":   "vless://" + testVMessUUID + "@0.0.0.0:443",
	} {
		_, err := BuildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
		if err == nil || !strings.Contains(err.Error(), "no TLS, REALITY or VLESS encryption") {
			t.Errorf("%s: err = %v, want the no-TLS refusal", name, err)
		}
	}
}

func TestTransportSecurity_PrivateServersAndSecuredLinksPass(t *testing.T) {
	resolveAs(t, nil)
	for name, link := range map[string]string{
		"lan_ip":        "vless://" + testVMessUUID + "@192.168.1.10:443",
		"loopback":      "vless://" + testVMessUUID + "@127.0.0.1:443",
		"link_local":    "vless://" + testVMessUUID + "@169.254.1.1:443",
		"ula_ipv6":      "vless://" + testVMessUUID + "@[fd00::1]:443",
		"localhost":     "vless://" + testVMessUUID + "@localhost:443",
		"tls_public":    "vless://" + testVMessUUID + "@1.2.3.4:443?security=tls&sni=a.example.com",
		"reality":       "vless://" + testVMessUUID + "@1.2.3.4:443?security=reality&sni=a.example.com&pbk=" + strings.Repeat("A", 43) + "&sid=0123",
		"trojan_public": "trojan://secret@1.2.3.4:443?sni=a.example.com",
	} {
		t.Run(name, func(t *testing.T) { buildLink(t, link) })
	}
}

func TestTransportSecurity_VLESSRealityRequiresPublicKey(t *testing.T) {
	const base = "vless://" + testVMessUUID + "@entry.example:443?security=reality&sni=front.example&sid=0123"
	previous := lookupIPv4
	lookupIPv4 = func(_ context.Context, host string) ([]net.IP, error) {
		t.Errorf("looked up %q before refusing the link", host)
		return nil, &net.DNSError{Err: "unexpected lookup", Name: host}
	}
	t.Cleanup(func() { lookupIPv4 = previous })
	for _, transport := range []string{"", "tcp", "raw", "grpc", "xhttp", "splithttp", "ws", "httpupgrade"} {
		for _, key := range []string{"", "&pbk=", "&pbk=%20"} {
			_, err := BuildConfig([]string{base + "&type=" + transport + key}, BalancerOptions{}, RoutingProfile{}, "none")
			if err == nil || !strings.Contains(err.Error(), "missing public key for REALITY") {
				t.Errorf("type=%q, key query=%q: got %v, want the missing public key refusal", transport, key, err)
			}
		}
	}
}

func TestTransportSecurity_DecidedOnTheAddressXrayGets(t *testing.T) {
	resolveAs(t, map[string]string{
		"lan.example.org": "192.168.1.10",
		"cdn.example.org": "1.2.3.4",
	})
	if res := buildLink(t, "vless://"+testVMessUUID+"@lan.example.org:443"); dialedAddress(t, res, OutboundTag) != "192.168.1.10" {
		t.Fatalf("dial address = %v", dialedAddress(t, res, OutboundTag))
	}
	_, err := BuildConfig([]string{"vless://" + testVMessUUID + "@localhost:443"}, BalancerOptions{}, RoutingProfile{}, "none")
	if err != nil {
		t.Fatalf("a private name that resolves to no address: %v", err)
	}
	_, err = BuildConfig([]string{"vless://" + testVMessUUID + "@cdn.example.org:443"}, BalancerOptions{}, RoutingProfile{}, "none")
	if err == nil || !strings.Contains(err.Error(), "no TLS, REALITY or VLESS encryption") {
		t.Fatalf("a name that resolves to a public address: %v", err)
	}
}

func TestTransportSecurity_ADownloadsIPv6AddressIsNoName(t *testing.T) {
	stream := &xrayConf.StreamConfig{XHTTPSettings: &xrayConf.SplitHTTPConfig{DownloadSettings: &xrayConf.StreamConfig{
		Address: &xrayConf.Address{Address: xrayNet.ParseAddress("fd00::9")},
	}}}
	err := requireVLESSStreamSecurity("192.168.1.10", stream, "none", func(host string) (string, error) {
		if host != "fd00::9" {
			t.Errorf("asked for %q", host)
		}
		return host, nil
	})
	if err != nil {
		t.Error(err)
	}
}

// Where the name does not show a server private only its address can, so a pool
// goes on without the one it has no address for. One known to be public still
// fails the pool.
func TestTransportSecurity_APoolLeavesOutAnUnresolvedServerInTheClear(t *testing.T) {
	resolveAs(t, map[string]string{"cdn.example.org": "1.2.3.4"})
	inTheClear := func(host string) string { return "vless://" + testVMessUUID + "@" + host + ":443" }
	const refusal = "no TLS, REALITY or VLESS encryption"

	res, err := BuildConfig([]string{inTheClear("lan.example.org"), inTheClear("nas.lan"), linkOne}, BalancerOptions{}, RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.PoolLinks, []string{inTheClear("nas.lan"), linkOne}) || res.LeftOut != 1 || !slices.Equal(res.Servers, []string{"nas.lan", "one.example"}) {
		t.Fatalf("pool = %v, servers = %v, left out %d", res.PoolLinks, res.Servers, res.LeftOut)
	}
	if fallback := res.Config.RouterConfig.Balancers[0].FallbackTag; fallback != res.OutboundTags[0] {
		t.Errorf("fallback = %q, want the first tag kept, %q", fallback, res.OutboundTags[0])
	}
	for _, links := range [][]string{
		{inTheClear("lan.example.org"), inTheClear("nas.example.org")},
		{inTheClear("cdn.example.org"), linkOne},
	} {
		if _, err := BuildConfig(links, BalancerOptions{}, RoutingProfile{}, "none"); err == nil || !strings.Contains(err.Error(), refusal) {
			t.Errorf("%v: err = %v, want the no-TLS refusal", links, err)
		}
	}
}

func TestTransportSecurity_VMessWithoutTLSIsNotRefused(t *testing.T) {
	buildLink(t, vmessShared(t, map[string]any{"add": "1.2.3.4", "net": "tcp", "tls": ""}))
}

func TestShadowsocks_MethodsXrayDroppedAreRefused(t *testing.T) {
	for _, method := range []string{"none", "plain", "rc4-md5", "aes-256-cfb", "chacha20"} {
		_, err := BuildConfig([]string{"ss://" + method + ":pw@1.2.3.4:8388"}, BalancerOptions{}, RoutingProfile{}, "none")
		if err == nil || !strings.Contains(err.Error(), "not supported") {
			t.Errorf("%s: err = %v, want the unsupported-method refusal", method, err)
		}
	}
}

func TestShadowsocks_SupportedMethodsBuild(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "AES-256-GCM", "chacha20-ietf-poly1305", "xchacha20-poly1305"} {
		t.Run(method, func(t *testing.T) { buildLink(t, "ss://"+method+":pw@1.2.3.4:8388") })
	}
	buildLink(t, "ss://2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg==@1.2.3.4:8388")
}

func TestShadowsocks_Base64UserinfoBuilds(t *testing.T) {
	for name, userinfo := range map[string]string{
		"padded":    base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pw")),
		"unpadded":  base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:p@ss:w")),
		"url_alpha": base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:>>>???")),
	} {
		t.Run(name, func(t *testing.T) { buildLink(t, "ss://"+userinfo+"@1.2.3.4:8388#n") })
	}
}

func TestShadowsocks_Base64UserinfoWithADroppedMethodIsRefused(t *testing.T) {
	userinfo := base64.StdEncoding.EncodeToString([]byte("aes-256-cfb:pw"))
	_, err := BuildConfig([]string{"ss://" + userinfo + "@1.2.3.4:8388"}, BalancerOptions{}, RoutingProfile{}, "none")
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("err = %v, want the unsupported-method refusal", err)
	}
}
