//go:build integration && !no_xray && !no_mihomo

package smoke

import (
	"context"
	"net"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
)

type resetTestDialer struct {
	dialer.Dialer
	sockets chan net.Conn
}

func (d resetTestDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, address)
	if err == nil {
		select {
		case d.sockets <- conn:
		default:
		}
	}
	return conn, err
}

func TestSmoke_GRPCRedialsAfterClosingServerSocket(t *testing.T) {
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			link, accepted := grpcResetLink(t)
			sockets := make(chan net.Conn, 1)
			underlay := resetTestDialer{dialer.NewDialer(), sockets}
			var dial func(context.Context, string, string) (net.Conn, error)
			if engine == "xray" {
				t.Cleanup(testsupport.EnableManagedSockets())
				managed, err := pinger.OpenXrayManagedDialer(link, func(xrayconfig.ServerDialTarget) owntraffic.Dial { return underlay.DialContext })
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(managed.Release)
				dial = managed.Dial
			} else {
				mapping, err := mihomoconfig.ProxyMapFromLink(link)
				if err != nil {
					t.Fatal(err)
				}
				proxy, err := adapter.ParseProxy(mapping, adapter.WithDialerForAPI(underlay))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = proxy.Close() })
				dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
					metadata := &C.Metadata{NetWork: C.TCP}
					if err := metadata.SetRemoteAddress(addr); err != nil {
						return nil, err
					}
					return proxy.DialContext(ctx, metadata)
				}
			}
			assertGRPCSocketRecovery(t, dial, accepted, func() {
				select {
				case socket := <-sockets:
					_ = socket.Close()
				default:
					t.Fatal("dialer did not record the server socket")
				}
			}, 1)
		})
	}
}
