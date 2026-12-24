//go:build !no_xray

package xraydialer

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
)

func kcpGoroutines() int {
	stacks := make([]byte, 4<<20)
	return strings.Count(string(stacks[:runtime.Stack(stacks, true)]), "transport/internet/kcp.(*Updater).run(")
}

// mKCP does not hear that its socket has closed: by itself it waits half a
// minute for the server and sends what is in flight again and again.
func TestMKCPEndsWithItsSocket(t *testing.T) {
	const vless = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443?type=kcp"
	for _, ending := range []struct {
		name string
		end  func(*InstanceSockets)
	}{{"reset", (*InstanceSockets).Reset}, {"close", (*InstanceSockets).Close}} {
		t.Run(ending.name, func(t *testing.T) {
			sockets, err := BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(sockets.Close)
			server := listenUDP(t)
			reads := make(chan string, 8)
			for _, query := range []string{"&mtu=1350", "&seed=fixture&headerType=wechat-video", "&security=tls&sni=entry.test"} {
				conn := dialLink(t, sockets, vless+query, server.LocalAddr(), xrayNet.Network_TCP)
				go func() { _, _ = conn.Write(make([]byte, 256<<10)) }()
				go func() {
					_, _ = conn.Read(make([]byte, 1))
					reads <- query
				}()
			}
			time.Sleep(300 * time.Millisecond)
			if len(reads) != 0 || kcpGoroutines() == 0 {
				t.Fatal("the connections ended by themselves")
			}
			ending.end(sockets)
			timeout := time.After(2 * time.Second)
			for range 3 {
				select {
				case <-reads:
				case <-timeout:
					t.Fatal("a reader still waits for the server")
				}
			}
			// Its slower timer looks every five seconds.
			for deadline := time.Now().Add(7 * time.Second); kcpGoroutines() != 0; time.Sleep(100 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%d of its goroutines still run", kcpGoroutines())
				}
			}
		})
	}
}
