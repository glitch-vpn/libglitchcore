//go:build !no_xray

package xraydialer

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// A route that dials a server at another address leaves its handshake alone: the
// name in it comes from the link or from the config's address.
func TestAnotherAddressKeepsTheHandshake(t *testing.T) {
	const configured, other = "203.0.113.7", "203.0.113.8"
	type greeting struct{ dialed, name string }
	greetings := make(chan greeting, 16)
	answer := socketOpener(func(_ *internet.DefaultSystemDialer, _ context.Context, _ xrayNet.Address, dst xrayNet.Destination, _ *internet.SocketConfig) (net.Conn, error) {
		if dst.Network == xrayNet.Network_UDP { // QUIC hides its greeting
			select {
			case greetings <- greeting{dst.Address.String(), ""}:
			default:
			}
			return nil, errors.New("heard enough")
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(5 * time.Second))
			_ = tls.Server(server, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				select {
				case greetings <- greeting{dst.Address.String(), hello.ServerName}:
				default:
				}
				return nil, errors.New("heard enough")
			}}).Handshake()
		}()
		return client, nil
	})
	previous := openSocketHook.Swap(&answer)
	t.Cleanup(func() { openSocketHook.Store(previous) })

	const vless = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@server.test:443?"
	const reality = "security=reality&type=tcp&fp=chrome&pbk=gdtgDEXry6dpwsJIyDnd6qVxUDMk9jRAthZnqHyDIUI&sid=455f"
	for what, link := range map[string]string{
		"TLS":                    vless + "security=tls",
		"Vision":                 vless + "security=tls&flow=xtls-rprx-vision",
		"WebSocket":              vless + "security=tls&type=ws&path=/x",
		"HTTPUpgrade":            vless + "security=tls&type=httpupgrade&path=/x",
		"gRPC":                   vless + "security=tls&type=grpc&serviceName=x",
		"XHTTP":                  vless + "security=tls&type=xhttp&path=/x",
		"REALITY":                vless + reality + "&sni=a.test",
		"REALITY without a name": vless + reality,
		"Trojan":                 "trojan://pw@server.test:443",
		"Hysteria2":              "hysteria2://pw@server.test:443",
	} {
		t.Run(what, func(t *testing.T) {
			var names []string
			for _, address := range []string{configured, other} {
				t.Run(address, func(t *testing.T) { // each session is over before the next
					res, err := xrayconfig.BuildConfigPreResolvedBy([]string{link}, xrayconfig.BalancerOptions{}, routing.Profile{}, xrayconfig.InstanceLogLevel,
						func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP(configured)}, nil })
					if err != nil {
						t.Fatal(err)
					}
					inst := startRoutedSession(t, res, func(_ context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
						server.Address = xrayNet.ParseAddress(address)
						return server, "", nil
					}, nil)
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					defer startTestDispatch(t, ctx, inst, "tcp:flow.test:443", "hello")()
					for {
						select {
						case got := <-greetings:
							if got.dialed == address {
								names = append(names, got.name)
								return
							}
						case <-ctx.Done():
							t.Fatalf("no handshake at %s", address)
						}
					}
				})
			}
			if len(names) != 2 {
				return
			}
			if names[0] != names[1] {
				t.Errorf("the handshake names %q at one address and %q at the other", names[0], names[1])
			}
			t.Logf("names %q", names[0])
		})
	}
}
