//go:build integration && !no_xray

package smoke

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

const (
	legacySeedMask   = `{"type":"mkcp-legacy","settings":{"value":"fixture seed"}}`
	legacyWeChatMask = `{"type":"mkcp-legacy","settings":{"header":"wechat"}}`
	legacyPlainMask  = `{"type":"mkcp-legacy"}`
)

func TestSmoke_XrayMKCP(t *testing.T) {
	core.Initialize()
	body := strings.Repeat("x", 256<<10)
	target := echoBodyOn(t, "127.0.0.1", body)
	cert, key, pin := managedSelfSignedCert(t, "entry.test")
	kcp := func(udp string) string {
		return `{"network":"kcp","kcpSettings":{"mtu":1300,"tti":20},"finalmask":{"udp":[` + udp + `]}`
	}
	vless := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
	vmess := fmt.Sprintf(`{"clients":[{"id":%q}]}`, testUUID)
	uuidLink := func(protocol string, port int) string {
		return fmt.Sprintf("%s://%s@127.0.0.1:%d?type=kcp", protocol, testUUID, port)
	}
	seeded := uuidLink("vless", startXrayManagedInbound(t, "vless", vless, kcp(legacySeedMask+","+legacyWeChatMask)+`}`))
	usual := uuidLink("vmess", startXrayManagedInbound(t, "vmess", vmess, kcp(legacyPlainMask)+`}`))
	bare := uuidLink("vless", startXrayManagedInbound(t, "vless", vless, kcp("")+`}`))
	secured := fmt.Sprintf("trojan://fixture@127.0.0.1:%d?type=kcp&security=tls&sni=entry.test&pcs=%s", startXrayManagedInbound(t, "trojan", `{"clients":[{"password":"fixture"}]}`,
		kcp(legacySeedMask)+fmt.Sprintf(`,"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)), pin)
	asked := startXrayManagedInbound(t, "vmess", vmess, kcp(legacySeedMask+`,{"type":"mkcp-legacy","settings":{"header":"dns","value":"fixture.example"}}`)+`}`)
	fromJSON := func(fields string) string {
		return "vmess://" + base64.StdEncoding.EncodeToString(fmt.Appendf(nil, `{"add":"127.0.0.1","port":"%d","id":%q,"net":"kcp",%s}`, asked, testUUID, fields))
	}
	const seed, header = "&seed=fixture%20seed", "&headerType=wechat-video"
	masks := "&fm=" + url.QueryEscape(`{"udp":[`+legacySeedMask+`,`+legacyWeChatMask+`]}`)
	requireAnswers(t, target.URL, map[string]bool{
		seeded + seed + header:               true,
		seeded + seed + header + "&mtu=8000": true,
		seeded + "&mtu=1300&tti=20" + masks:  true,
		seeded + header:                      false,
		seeded + seed:                        false,
		usual:                                true,
		usual + "&headerType=none&mtu=1300":  true,
		usual + "&mtu=1300&tti=20":           false,
		bare + "&mtu=1300&tti=20":            true,
		bare:                                 false,
		secured + seed:                       true,
		secured:                              false,
		fromJSON(`"type":"dns","host":"fixture.example","path":"fixture seed"`): true,
		fromJSON(`"type":"none","path":"fixture seed"`):                         false,
	})

	ev := captureEvents(t)
	port := startEngineInProxyMode(t, "xray", seeded+seed+header, map[string]string{
		"disableIPv6": "1", "probeUrl": target.URL, "resolveExternalIp": "0",
	}, nil)
	ev.waitFor(t, core.EngineConnected, 30*time.Second)
	held := func() net.Conn {
		fetchOnce(t, socksDialer(t, port), target.URL, len(body))
		return holdOpen(t, socksDialer(t, port), target.Listener.Addr().String())
	}
	conn := held()
	core.EngineResetConnections()
	requireClosedByPeer(t, conn)
	conn = held()
	stopEngine(t, "xray")
	requireClosedByPeer(t, conn)
}
