//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/xtls/xray-core/app/proxyman"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

const plainServer = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@"

func answerSystemLookups(t *testing.T) {
	t.Helper()
	answers := map[string][]string{
		"nas.lan":   {"2001:db8::7", "fd00::7", "203.0.113.7", "172.17.0.1", "192.168.1.7"},
		"zone.lan":  {"fe80::7%3"},
		"other.lan": {"203.0.113.7", "2001:db8::7"},
	}
	system := systemAddresses
	t.Cleanup(func() { systemAddresses = system })
	systemAddresses = func(_ context.Context, host string) (found []net.IPAddr, _ error) {
		for _, address := range answers[host] {
			ip, zone, _ := strings.Cut(address, "%")
			found = append(found, net.IPAddr{IP: net.ParseIP(ip), Zone: zone})
		}
		return found, nil
	}
}

// markedStream is the first outbound's stream as a probe marks it.
func markedStream(t *testing.T, res *xrayconfig.BuildResult, route SocketRoute) *internet.StreamConfig {
	t.Helper()
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, "")
	if err != nil {
		t.Fatal(err)
	}
	sockets, err := bindProbeSockets(built, route, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sockets.Close)
	at := slices.IndexFunc(built.Outbound, func(ob *xrayCore.OutboundHandlerConfig) bool { return ob.Tag == res.OutboundTags[0] })
	sender, err := built.Outbound[at].SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	return sender.(*proxyman.SenderConfig).StreamSettings
}

// requireDials has no socket open, so that every address worth a try is tried.
func requireDials(t *testing.T, stream *internet.StreamConfig, host string, want ...openedSocket) {
	t.Helper()
	opened := recordSockets(t)
	for _, network := range []xrayNet.Network{xrayNet.Network_TCP, xrayNet.Network_UDP} {
		for i := range want {
			want[i].network = network.SystemString()
		}
		_, err := (&managedSystemDialer{}).Dial(t.Context(), nil, xrayNet.Destination{Network: network, Address: xrayNet.ParseAddress(host), Port: 443}, stream.SocketSettings)
		if got := opened(); !slices.Equal(got, want) || err == nil {
			t.Errorf("%s: opened %v, want %v (%v)", network, got, want, err)
		}
	}
}

// A VLESS server with neither TLS nor encryption is dialed at its private
// addresses in turn, each by its own way out, whether the dial's route or the
// system finds them.
func TestAPlainServerIsDialedAtItsPrivateAddresses(t *testing.T) {
	answerSystemLookups(t)
	// finding is a route like the session's on Windows: it finds the name's
	// addresses, or leaves the name to the system with the default way out.
	finding := func(addresses ...string) SocketRoute {
		return func(ctx context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
			if server.Address.Family().IsIP() {
				if server.Address.String() == "192.168.1.7" {
					return server, "USB", nil
				}
				return server, "Ethernet", nil
			}
			if len(addresses) == 0 {
				return server, "Ethernet", nil
			}
			var ips []net.IP
			for _, address := range addresses {
				ips = append(ips, net.ParseIP(address))
			}
			NoteAddresses(ctx, ips)
			server.Address = xrayNet.IPAddress(ips[0])
			return server, "Ethernet", nil
		}
	}
	at := func(address, name string) openedSocket { return openedSocket{"", address, name} }
	for _, test := range []struct {
		what, link string
		route      SocketRoute
		want       []openedSocket
	}{
		{"private among public", "nas.lan", nil, []openedSocket{at("172.17.0.1:443", ""), at("192.168.1.7:443", ""), at("[fd00::7]:443", "")}},
		{"by the adapter of each", "nas.lan", finding(), []openedSocket{at("172.17.0.1:443", "Ethernet"), at("192.168.1.7:443", "USB"), at("[fd00::7]:443", "Ethernet")}},
		{"with a zone", "zone.lan", finding(), []openedSocket{at("[fe80::7%3]:443", "")}},
		{"public", "other.lan", nil, nil},
		{"found by the route", "other.lan", finding("203.0.113.7", "192.168.1.7", "10.0.0.7"), []openedSocket{at("192.168.1.7:443", "USB"), at("10.0.0.7:443", "Ethernet")}},
		{"moved by the route", "nas.lan", func(_ context.Context, server xrayNet.Destination) (xrayNet.Destination, string, error) {
			if server.Address.Family().IsIP() {
				server.Address = xrayNet.ParseAddress("203.0.113.7")
			}
			return server, "", nil
		}, nil},
		{"public by the route", "nas.lan", finding("203.0.113.7"), nil},
	} {
		t.Run(test.what, func(t *testing.T) {
			for _, transport := range []string{"tcp", "ws"} {
				res, err := xrayconfig.BuildConfigResolvingAtDial(plainServer + test.link + ":443?type=" + transport)
				if err != nil {
					t.Fatal(err)
				}
				requireDials(t, markedStream(t, res, test.route), test.link, test.want...)
			}
		})
	}
	for what, link := range map[string]string{
		"TLS":              plainServer + "other.lan:443?security=tls",
		"VLESS encryption": plainServer + "other.lan:443?encryption=mlkem768x25519plus.native.0rtt." + strings.Repeat("A", 43),
		"another protocol": "ss://chacha20-ietf-poly1305:pw@other.lan:443",
	} {
		t.Run("the name stays with "+what, func(t *testing.T) {
			res, err := xrayconfig.BuildConfigResolvingAtDial(link)
			if err != nil {
				t.Fatal(err)
			}
			requireDials(t, markedStream(t, res, nil), "other.lan", at("other.lan:443", ""))
		})
	}
}

func TestADownloadServerIsDialedByItsOwnSecurity(t *testing.T) {
	answerSystemLookups(t)
	for _, test := range []struct {
		main, download string
		want           []openedSocket
	}{
		{"tls", "none", nil},
		{"none", "tls", []openedSocket{{"", "other.lan:443", ""}}},
	} {
		t.Run(test.main+" and "+test.download, func(t *testing.T) {
			res, err := xrayconfig.BuildConfigResolvingAtDial(plainServer + "nas.lan:443?type=xhttp&security=" + test.main + "&extra=" +
				url.QueryEscape(`{"downloadSettings":{"address":"other.lan","port":443,"network":"xhttp","security":"`+test.download+`"}}`))
			if err != nil {
				t.Fatal(err)
			}
			settings, err := markedStream(t, res, nil).TransportSettings[0].Settings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			requireDials(t, settings.(*splithttp.Config).DownloadSettings, "other.lan", test.want...)
		})
	}
}

type connAt struct {
	net.Conn
	peer net.Addr
}

func (c connAt) RemoteAddr() net.Addr { return c.peer }

func TestAManagedSocketToAPlainServerNeedsAPrivatePeer(t *testing.T) {
	for address, private := range map[string]bool{"192.168.1.7": true, "203.0.113.7": false} {
		marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			t.Cleanup(func() { _ = server.Close() })
			return connAt{client, &net.TCPAddr{IP: net.ParseIP(address), Port: 443}}, nil
		}, socketPolicy{})
		t.Cleanup(release)
		sockets := newInstanceSockets()
		t.Cleanup(sockets.Close)
		stream := &internet.StreamConfig{SocketSettings: &internet.SocketConfig{Interface: marker}}
		if err := sockets.markStream(stream, instanceSocketDial{sockets: sockets, plainVLESS: true}); err != nil {
			t.Fatal(err)
		}
		conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, xrayNet.TCPDestination(xrayNet.DomainAddress("nas.lan"), 443), stream.SocketSettings)
		if (err == nil) != private || errors.Is(err, net.ErrClosed) {
			t.Errorf("%s: %v", address, err)
		}
		if conn != nil {
			_ = conn.Close()
		}
	}
}
