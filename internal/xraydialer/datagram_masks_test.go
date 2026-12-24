//go:build !no_xray

package xraydialer

import (
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// dialLink opens the stream of a link to server under sockets.
func dialLink(t *testing.T, sockets *InstanceSockets, link string, server net.Addr, network xrayNet.Network) stat.Connection {
	t.Helper()
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := res.Config.OutboundConfigs[0].StreamSetting.Build()
	if err != nil {
		t.Fatal(err)
	}
	if err := sockets.markStream(stream, instanceSocketDial{sockets: sockets}); err != nil {
		t.Fatal(err)
	}
	settings, err := internet.ToMemoryStreamConfig(stream)
	if err != nil {
		t.Fatal(err)
	}
	dest := xrayNet.DestinationFromAddr(server)
	dest.Network = network
	conn, err := internet.Dial(t.Context(), dest, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func listenUDP(t *testing.T) net.PacketConn {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

// Xray builds a masked datagram in a buffer of 8 KiB, and panics past it.
func TestDatagramItsMaskHasNoRoomForIsDropped(t *testing.T) {
	const link = "ss://aes-256-gcm:fixture@127.0.0.1:443?fm="
	for name, mask := range map[string]string{
		"custom header": `{"type":"header-custom","settings":{"client":[{"rand":2000}]}}`,
		"gecko":         `{"type":"salamander","settings":{"password":"fixture","packetSize":"100-200"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			sockets, err := BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(sockets.Close)
			server := listenUDP(t)
			conn := dialLink(t, sockets, link+url.QueryEscape(`{"udp":[`+mask+`]}`), server.LocalAddr(), xrayNet.Network_UDP)
			for _, size := range []int{8190, 1200} {
				if _, err := conn.Write(make([]byte, size)); err != nil {
					t.Fatalf("a datagram of %d bytes: %v", size, err)
				}
			}
			_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
			if n, _, err := server.ReadFrom(make([]byte, 64<<10)); err != nil || n > 4000 {
				t.Errorf("the server got %d bytes first, %v", n, err)
			}
		})
	}
}
