//go:build !no_xray

package xraydialer

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
)

type openedSocket struct{ network, server, boundTo string }

// recordServerSockets takes the place of the system dialer: it notes what each
// socket would be opened with and opens none.
func recordServerSockets(t *testing.T) (opened func() []openedSocket) {
	t.Helper()
	var mu sync.Mutex
	var sockets []openedSocket
	system := openServerSocket
	openServerSocket = func(_ *internet.DefaultSystemDialer, _ context.Context, _ xrayNet.Address, dst xrayNet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		sockets = append(sockets, openedSocket{dst.Network.SystemString(), dst.NetAddr(), opts.GetInterface()})
		return nil, errors.New("recorded, not opened")
	}
	t.Cleanup(func() { openServerSocket = system })
	return func() []openedSocket {
		mu.Lock()
		defer mu.Unlock()
		taken := sockets
		sockets = nil
		return taken
	}
}

func startRoutedSession(t *testing.T, res *xrayconfig.BuildResult, route ServerRoute) *xrayCore.Instance {
	t.Helper()
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, "")
	if err != nil {
		t.Fatal(err)
	}
	instance.StripLogApp(built)
	sockets, err := BindSessionSockets(built, res, route)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := NewSession(t.Context(), built)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sockets.Close()
		EndSession(inst)
		_ = Close(inst)
	})
	return inst
}

// Whatever opens it, a socket toward a server is bound to the interface that
// is the default when it is opened, and a name is dialed at the address the
// route finds for it: the tunnel's routes name no server, so a socket missed
// here would enter the tunnel it carries.
func TestEveryServerSocketIsBoundToTheInterfaceThatIsDefaultNow(t *testing.T) {
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	vless := func(query string) string { return "vless://" + id + "@203.0.113.7:443?" + query }
	download := func(query string) string {
		return vless(query + "&extra=" + url.QueryEscape(`{"downloadSettings":{"address":"download.test","port":8443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"download.test"`+
			`},"xhttpSettings":{"path":"/x"}}}`))
	}
	server := func(network string) openedSocket { return openedSocket{network, "203.0.113.7:443", ""} }
	chain := routing.Profile{
		Tiers: []routing.Tier{{Routes: []routing.Route{{To: "c1", Match: []string{"full:flow.test"}}}}},
		Targets: &routing.Targets{
			Version: 1,
			Servers: []routing.TargetServer{{ID: "entry", Link: vless("security=tls")}, {ID: "exit", Link: "trojan://pw@exit.test:443?security=tls&type=ws"}},
			Chains:  []routing.TargetChain{{ID: "c1", Hops: []string{"entry", "exit"}}},
		},
	}
	for _, test := range []struct {
		what    string
		link    string
		profile routing.Profile
		change  func(*xrayConf.OutboundDetourConfig) // for a transport no link names
		flow    string                               // the app's network, tcp when empty
		want    []openedSocket
	}{
		{what: "TCP", link: vless("security=tls&type=tcp"), want: []openedSocket{server("tcp")}},
		{what: "REALITY", link: vless("security=reality&type=tcp&fp=chrome&sni=a.test&pbk=gdtgDEXry6dpwsJIyDnd6qVxUDMk9jRAthZnqHyDIUI&sid=455f"), want: []openedSocket{server("tcp")}},
		{what: "WebSocket", link: vless("security=tls&type=ws&path=/x"), want: []openedSocket{server("tcp")}},
		{what: "gRPC", link: vless("security=tls&type=grpc&serviceName=x"), want: []openedSocket{server("tcp")}},
		{what: "HTTPUpgrade", link: vless("security=tls&type=httpupgrade&path=/x"), want: []openedSocket{server("tcp")}},
		{what: "XHTTP over HTTP/2", link: vless("security=tls&type=xhttp&path=/x"), want: []openedSocket{server("tcp")}},
		{what: "XHTTP over HTTP/3", link: vless("security=tls&type=xhttp&path=/x&alpn=h3"), want: []openedSocket{server("udp")}},
		{what: "XHTTP with a download server", link: download("security=tls&type=xhttp&path=/x&mode=stream-up"),
			want: []openedSocket{server("tcp"), {"tcp", "198.51.100.9:8443", ""}}},
		{what: "VMess", link: "vmess://" + id + "@203.0.113.7:443?security=tls&type=ws", want: []openedSocket{server("tcp")}},
		{what: "Trojan", link: "trojan://pw@203.0.113.7:443?security=tls", want: []openedSocket{server("tcp")}},
		{what: "Shadowsocks", link: "ss://chacha20-ietf-poly1305:pw@203.0.113.7:443", want: []openedSocket{server("tcp")}},
		{what: "Shadowsocks UDP", link: "ss://chacha20-ietf-poly1305:pw@203.0.113.7:443", flow: "udp", want: []openedSocket{server("udp")}},
		{what: "Shadowsocks by name", link: "ss://chacha20-ietf-poly1305:pw@download.test:443", want: []openedSocket{{"tcp", "198.51.100.9:443", ""}}},
		{what: "SOCKS5", link: "socks://203.0.113.7:443", want: []openedSocket{server("tcp")}},
		{what: "HTTP proxy", link: "https://203.0.113.7:443", want: []openedSocket{server("tcp")}},
		{what: "mKCP", link: "vmess://" + id + "@203.0.113.7:443", change: func(ob *xrayConf.OutboundDetourConfig) {
			network := xrayConf.TransportProtocol("kcp")
			ob.StreamSetting = &xrayConf.StreamConfig{Network: &network, KCPSettings: &xrayConf.KCPConfig{}}
		}, want: []openedSocket{server("udp")}},
		{what: "Hysteria", link: vless("security=tls"), change: func(ob *xrayConf.OutboundDetourConfig) {
			network := xrayConf.TransportProtocol("hysteria")
			settings := json.RawMessage(`{"version":2,"address":"203.0.113.7","port":443}`)
			ob.Protocol, ob.Settings = "hysteria", &settings
			ob.StreamSetting = &xrayConf.StreamConfig{Network: &network, Security: "tls", TLSSettings: &xrayConf.TLSConfig{ServerName: "a.test"},
				HysteriaSettings: &xrayConf.HysteriaConfig{Version: 2, Auth: "pw"}}
		}, want: []openedSocket{server("udp")}},
		{what: "a chain", link: "ss://chacha20-ietf-poly1305:pw@203.0.113.99:443", profile: chain, want: []openedSocket{server("tcp")}},
	} {
		t.Run(test.what, func(t *testing.T) {
			opened := recordServerSockets(t)
			var mu sync.Mutex
			physical := "Wi-Fi"
			route := func(_ context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
				mu.Lock()
				defer mu.Unlock()
				if server.Address.Family().IsDomain() && server.Address.Domain() == "download.test" {
					server.Address = xrayNet.ParseAddress("198.51.100.9")
				}
				return server, physical, nil
			}
			res, err := xrayconfig.BuildConfigPreResolvedBy([]string{test.link}, xrayconfig.BalancerOptions{}, test.profile, xrayconfig.InstanceLogLevel,
				func(context.Context, string) ([]net.IP, error) { return nil, errors.New("left to the dial") })
			if err != nil {
				t.Fatal(err)
			}
			if test.change != nil {
				test.change(&res.Config.OutboundConfigs[0])
			}
			inst := startRoutedSession(t, res, route)
			for _, name := range []string{"Wi-Fi", "Ethernet"} {
				mu.Lock()
				physical = name
				mu.Unlock()
				opened()
				want := slices.Clone(test.want)
				for i := range want {
					want[i].boundTo = name
				}
				requireSockets(t, inst, test.flow, opened, want)
			}
		})
	}
}

// requireSockets sends one flow into the instance and waits for a socket to
// each server wanted; any other socket fails the test.
func requireSockets(t *testing.T, inst *xrayCore.Instance, network string, opened func() []openedSocket, want []openedSocket) {
	t.Helper()
	if network == "" {
		network = "tcp"
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	go func() {
		if conn, err := Dial(ctx, inst, "", network, "flow.test:443"); err == nil {
			_, _ = conn.Write([]byte("hello"))
			<-ctx.Done()
			_ = conn.Close()
		}
	}()
	missing := slices.Clone(want)
	for len(missing) > 0 {
		for _, socket := range opened() {
			if !slices.Contains(want, socket) {
				t.Fatalf("opened %+v, want only %+v", socket, want)
			}
			missing = slices.DeleteFunc(missing, func(w openedSocket) bool { return w == socket })
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no socket %+v was opened", missing)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// A route that finds no way out refuses the dial: opened all the same, the
// socket would enter the tunnel.
func TestAServerSocketWithNoWayOutIsNotOpened(t *testing.T) {
	opened := recordServerSockets(t)
	noWayOut := errors.New("no default interface")
	sockets, err := BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{}, func(_ context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
		return server, "", noWayOut
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sockets.Close)
	stream := &internet.StreamConfig{}
	if err := sockets.markStream(stream); err != nil {
		t.Fatal(err)
	}
	_, err = (&managedSystemDialer{}).Dial(t.Context(), nil, xrayNet.TCPDestination(xrayNet.ParseAddress("203.0.113.7"), 443), stream.SocketSettings)
	if !errors.Is(err, noWayOut) || len(opened()) != 0 {
		t.Fatalf("dial = %v, opened %v, want the route's refusal and no socket", err, opened())
	}
}
