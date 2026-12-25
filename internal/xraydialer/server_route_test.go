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

// recordSockets takes the place of the system dialer: it notes what each
// socket would be opened with and opens none.
func recordSockets(t *testing.T) (opened func() []openedSocket) {
	t.Helper()
	var mu sync.Mutex
	var sockets []openedSocket
	record := socketOpener(func(_ *internet.DefaultSystemDialer, _ context.Context, _ xrayNet.Address, dst xrayNet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		sockets = append(sockets, openedSocket{dst.Network.SystemString(), dst.NetAddr(), opts.GetInterface()})
		return nil, errors.New("recorded, not opened")
	})
	previous := openSocketHook.Swap(&record)
	t.Cleanup(func() { openSocketHook.Store(previous) })
	return func() []openedSocket {
		mu.Lock()
		defer mu.Unlock()
		taken := sockets
		sockets = nil
		return taken
	}
}

func startRoutedSession(t *testing.T, res *xrayconfig.BuildResult, servers, direct SocketRoute) *xrayCore.Instance {
	t.Helper()
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, "")
	if err != nil {
		t.Fatal(err)
	}
	instance.StripLogApp(built)
	sockets, err := BindSessionSockets(built, res, func(string) SocketRoute { return servers }, direct)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := NewSession(t.Context(), built)
	if err != nil {
		t.Fatal(err)
	}
	sockets.SetSession(inst)
	t.Cleanup(func() {
		sockets.Close()
		_ = Close(inst)
		sockets.WaitForHops()
		EndSession(inst)
	})
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	return inst
}

// Whatever opens it, a socket toward a server is bound to the interface that
// is the default when it is opened, and a name is dialed at the address the
// route finds for it: the tunnel's routes name no server, so a socket missed
// here would enter the tunnel it carries.
func TestEveryServerSocketIsBoundToTheInterfaceThatIsDefaultNow(t *testing.T) {
	for _, host := range []string{"203.0.113.7", "server.test"} {
		t.Run(host, func(t *testing.T) { requireBoundServerSockets(t, host) })
	}
}

// requireBoundServerSockets runs every transport to the server at 203.0.113.7,
// which its link names as host.
func requireBoundServerSockets(t *testing.T, host string) {
	t.Helper()
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	vless := func(query string) string { return "vless://" + id + "@" + host + ":443?" + query }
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
		{what: "VMess", link: "vmess://" + id + "@" + host + ":443?security=tls&type=ws", want: []openedSocket{server("tcp")}},
		{what: "Trojan", link: "trojan://pw@" + host + ":443?security=tls", want: []openedSocket{server("tcp")}},
		{what: "Shadowsocks", link: "ss://chacha20-ietf-poly1305:pw@" + host + ":443", want: []openedSocket{server("tcp")}},
		{what: "Shadowsocks UDP", link: "ss://chacha20-ietf-poly1305:pw@" + host + ":443", flow: "udp", want: []openedSocket{server("udp")}},
		{what: "SOCKS5", link: "socks://" + host + ":443", want: []openedSocket{server("tcp")}},
		{what: "HTTP proxy", link: "https://" + host + ":443", want: []openedSocket{server("tcp")}},
		{what: "mKCP", link: "vmess://" + id + "@" + host + ":443", change: func(ob *xrayConf.OutboundDetourConfig) {
			network := xrayConf.TransportProtocol("kcp")
			ob.StreamSetting = &xrayConf.StreamConfig{Network: &network, KCPSettings: &xrayConf.KCPConfig{}}
		}, want: []openedSocket{server("udp")}},
		{what: "Hysteria", link: vless("security=tls"), change: func(ob *xrayConf.OutboundDetourConfig) {
			network := xrayConf.TransportProtocol("hysteria")
			settings := json.RawMessage(`{"version":2,"address":"` + host + `","port":443}`)
			ob.Protocol, ob.Settings = "hysteria", &settings
			ob.StreamSetting = &xrayConf.StreamConfig{Network: &network, Security: "tls", TLSSettings: &xrayConf.TLSConfig{ServerName: "a.test"},
				HysteriaSettings: &xrayConf.HysteriaConfig{Version: 2, Auth: "pw"}}
		}, want: []openedSocket{server("udp")}},
		{what: "a chain", link: "ss://chacha20-ietf-poly1305:pw@203.0.113.99:443", profile: chain, want: []openedSocket{server("tcp")}},
	} {
		t.Run(test.what, func(t *testing.T) {
			opened := recordSockets(t)
			var mu sync.Mutex
			physical := "Wi-Fi"
			route := func(_ context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
				mu.Lock()
				defer mu.Unlock()
				if server.Address.Family().IsDomain() {
					switch server.Address.Domain() {
					case "server.test":
						server.Address = xrayNet.ParseAddress("203.0.113.7")
					case "download.test":
						server.Address = xrayNet.ParseAddress("198.51.100.9")
					}
				}
				return server, physical, nil
			}
			res, err := xrayconfig.BuildConfigPreResolvedBy([]string{test.link}, xrayconfig.BalancerOptions{}, test.profile, xrayconfig.InstanceLogLevel,
				func(string, bool) (net.IP, error) { return nil, errors.New("left to the dial") })
			if err != nil {
				t.Fatal(err)
			}
			if test.change != nil {
				test.change(&res.Config.OutboundConfigs[0])
			}
			inst := startRoutedSession(t, res, route, nil)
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
	stop := startTestDispatch(t, ctx, inst, network+":flow.test:443", "hello")
	defer stop()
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
	opened := recordSockets(t)
	noWayOut := errors.New("no default interface")
	sockets := newInstanceSockets()
	t.Cleanup(sockets.Close)
	stream := &internet.StreamConfig{}
	if err := sockets.markStream(stream, instanceSocketDial{sockets: sockets, route: func(_ context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
		return server, "", noWayOut
	}}); err != nil {
		t.Fatal(err)
	}
	_, err := (&managedSystemDialer{}).Dial(t.Context(), nil, xrayNet.TCPDestination(xrayNet.ParseAddress("203.0.113.7"), 443), stream.SocketSettings)
	if !errors.Is(err, noWayOut) || len(opened()) != 0 {
		t.Fatalf("dial = %v, opened %v, want the route's refusal and no socket", err, opened())
	}
}

// A direct flow leaves by the interface that leads out when its socket opens,
// at its name's IPv4 address where the session asks for that.
func TestEveryDirectSocketTakesTheWayOutAsItOpens(t *testing.T) {
	profile := routing.Profile{
		Mode:            routing.ModeProxyAll,
		DirectIPv4First: true,
		Tiers: []routing.Tier{
			{Direct: []string{"full:flow.test", "198.51.100.0/24"}},
			{Block: []string{"192.0.2.0/24"}},
		},
	}
	res, err := xrayconfig.BuildConfig([]string{"socks://203.0.113.7:443"}, xrayconfig.BalancerOptions{}, profile, xrayconfig.InstanceLogLevel)
	if err != nil {
		t.Fatal(err)
	}
	res.Config.DNSConfig = &xrayConf.DNSConfig{Hosts: &xrayConf.HostsWrapper{}}
	if err := json.Unmarshal([]byte(`{"flow.test":["2001:db8::9","198.51.100.9"]}`), res.Config.DNSConfig.Hosts); err != nil {
		t.Fatal(err)
	}
	opened := recordSockets(t)
	var mu sync.Mutex
	wayOut := ""
	direct := func(_ context.Context, destination xrayNet.Destination) (xrayNet.Destination, string, error) {
		mu.Lock()
		defer mu.Unlock()
		return destination, wayOut, nil
	}
	inst := startRoutedSession(t, res, nil, direct)
	for _, name := range []string{"Wi-Fi", "Ethernet"} {
		mu.Lock()
		wayOut = name
		mu.Unlock()
		opened()
		for _, network := range []string{"tcp", "udp"} {
			requireSockets(t, inst, network, opened, []openedSocket{{network, "198.51.100.9:443", name}})
			opened()
		}
	}
}

func TestADirectSocketOutlivesAResetAndClosesWithTheSession(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	destination, err := xrayNet.ParseDestination("tcp:" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sockets := newInstanceSockets()
	sockets.direct = newInstanceSockets()
	t.Cleanup(sockets.Close)
	stream := &internet.StreamConfig{}
	if err := sockets.direct.markStream(stream, instanceSocketDial{sockets: sockets.direct}); err != nil {
		t.Fatal(err)
	}
	conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, destination, stream.SocketSettings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sockets.Reset()
	if err := conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("reset closed the direct connection: %v", err)
	}
	sockets.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Minute)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("direct socket after close = %v, want net.ErrClosed", err)
	}
	if _, err := (&managedSystemDialer{}).Dial(t.Context(), nil, destination, stream.SocketSettings); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a dial after the end = %v, want net.ErrClosed", err)
	}
}
