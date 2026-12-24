//go:build integration && !no_xray

package smoke

import (
	"fmt"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
)

func TestSmoke_XrayDocumentChain(t *testing.T) {
	core.Initialize()
	t.Cleanup(testsupport.EnableManagedSockets())
	const settings = `{"method":"aes-128-gcm","password":"test"}`
	exit := startXrayManagedInbound(t, "vless", fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID),
		`{"network":"xhttp","xhttpSettings":{"path":"/only","sessionIDPlacement":"header","sessionIDKey":"X-Key"}}`)
	entry := startXrayManagedInbound(t, "shadowsocks", settings, "{}")
	payload := fmt.Sprintf(`[{"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none"},
		"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/only","mode":"stream-up","extra":{
			"sessionPlacement":"header","sessionKey":"X-Key","downloadSettings":{"address":"127.0.0.1","port":%d,
				"network":"xhttp","xhttpSettings":{"path":"/only","sessionPlacement":"header","sessionKey":"X-Key"}}}}}},
		{"protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":%d,"method":"aes-128-gcm","password":"test"}}]`, exit, testUUID, exit, entry)
	link, err := documentlink.Encode(documentlink.Xray, "", []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	// The physical dialer accepts only the relay's port.
	assertManagedXrayExit(t, link, entry, nil)
	echo := echoBody(t, "exit")
	ev := captureEvents(t)
	port := startEngineInProxyMode(t, "xray", link, map[string]string{"disableIPv6": "1", "probeUrl": echo.URL, "resolveExternalIp": "0"}, nil)
	ev.waitFor(t, core.EngineConnected, 10*time.Second)
	fetchOnce(t, socksDialer(t, port), echo.URL, len("exit"))
	stopEngine(t, "xray")
}
