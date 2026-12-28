//go:build !no_xray

package pinger

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
)

// Xray's WireGuard has this side look the ping address up, before a handshake.
func TestAWireGuardServerIsPingedByName(t *testing.T) {
	xraydialer.InstallManagedDialer()
	t.Cleanup(testsupport.EnableManagedSockets())
	const key = "gTsOy/CY9QScEmonjo7Wt6yF7WxLJXOBgpd24MmUH0Y="
	for _, target := range []string{"127.0.0.1:9", "localhost:9"} {
		for _, managed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s managed %v", target, managed), func(t *testing.T) {
				server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				link, err := documentlink.Encode(documentlink.Xray, "", []byte(fmt.Sprintf(`[{"protocol":"wireguard","settings":{"address":["10.66.0.2/32"],"secretKey":%q,"peers":[{"publicKey":%q,"endpoint":"%s"}]}}]`, key, key, server.LocalAddr())))
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				var dialer *Dialer
				if managed {
					dialer, err = OpenXrayManagedDialer(link, func(xrayconfig.ServerDialTarget) owntraffic.Dial {
						return (&net.Dialer{}).DialContext
					})
				} else {
					dialer, err = NewDialer(context.Background(), "xray", link, nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer dialer.Release()
				conn, err := dialer.Dial(ctx, "tcp", target)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				go func() { _, _ = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n")) }()
				_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
				if n, _, err := server.ReadFromUDP(make([]byte, 2000)); n != 148 {
					t.Errorf("the server got %d bytes (%v), want a handshake", n, err)
				}
			})
		}
	}
}
