//go:build !no_mihomo && !no_xray

package core

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

const sitesAddress = "203.0.113.99"

const sitesIPv6Address = "2001:db8::99"

// namingSocks is a SOCKS5 server that reports the host each flow was for: a
// CONNECT's as "tcp:<host>", a datagram's as "udp:<host>". mihomo sends a
// datagram to the address its resolver finds for the name, so there the query
// the server carries tells the name. A question to a DNS server is
// answered with sitesAddress and sitesIPv6Address, a name under v4.example or
// v6.example with the one of them; no server is there at an address of a home.
func namingSocks(t *testing.T) (port int, asked chan string) {
	t.Helper()
	return namingSocksAt(t, "127.0.0.1:0")
}

func namingSocksAt(t *testing.T, address string) (port int, asked chan string) {
	t.Helper()
	asked = make(chan string, 64)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close(); _ = relay.Close() })
	go func() {
		datagram := make([]byte, 2048)
		for {
			n, client, err := relay.ReadFrom(datagram)
			if err != nil {
				return
			}
			destination, payload, err := socks5.DecodeUDPPacket(datagram[:n])
			if err != nil {
				continue
			}
			host, _, _ := net.SplitHostPort(destination.String())
			query := new(D.Msg)
			if query.Unpack(payload) == nil && len(query.Question) == 1 {
				host = strings.TrimSuffix(query.Question[0].Name, ".")
				if to := destination.UDPAddr(); to != nil && !to.IP.IsPrivate() {
					answer := new(D.Msg).SetReply(query)
					kind := query.Question[0].Qtype
					header := D.RR_Header{Name: query.Question[0].Name, Rrtype: kind, Class: D.ClassINET, Ttl: 60}
					switch {
					case kind == D.TypeA && !strings.HasSuffix(host, "v6.example"):
						answer.Answer = []D.RR{&D.A{Hdr: header, A: net.ParseIP(sitesAddress)}}
					case kind == D.TypeAAAA && !strings.HasSuffix(host, "v4.example"):
						answer.Answer = []D.RR{&D.AAAA{Hdr: header, AAAA: net.ParseIP(sitesIPv6Address)}}
					}
					packed, _ := answer.Pack()
					reply, _ := socks5.EncodeUDPPacket(destination, packed)
					_, _ = relay.WriteTo(reply, client)
				}
			}
			asked <- "udp:" + host
		}
	}()
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				greeting := make([]byte, 2)
				if _, err := io.ReadFull(client, greeting); err != nil {
					return
				}
				_, _ = io.CopyN(io.Discard, client, int64(greeting[1]))
				_, _ = client.Write([]byte{5, 0})
				command := make([]byte, 3)
				if _, err := io.ReadFull(client, command); err != nil {
					return
				}
				destination, err := socks5.ReadAddr0(client)
				if err != nil {
					return
				}
				if command[1] == socks5.CmdConnect {
					host, _, _ := net.SplitHostPort(destination.String())
					asked <- "tcp:" + host
				}
				_, _ = client.Write(append([]byte{5, 0, 0}, socks5.ParseAddr(relay.LocalAddr().String())...))
				_, _ = io.Copy(io.Discard, client)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, asked
}

// fakeSession is a session of either engine as the TUN layer meets it.
type fakeSession struct {
	fakeFor func(name string, qtype uint16) netip.Addr
	connect func(dst netip.AddrPort)
	send    func(dst netip.AddrPort)
	end     func()
}

func xrayFakeSession(t *testing.T, socksPort int, dns dnsconfig.Config) fakeSession {
	t.Helper()
	run := newTestXrayRun(t, socksProxiedConfig(t, routing.Profile{}, socksPort, dns), []string{xrayconfig.OutboundTag})
	if err := run.inst.Start(); err != nil {
		t.Fatal(err)
	}
	app := xrayAppEntry(t, run.session, run.inst)
	return fakeSession{
		fakeFor: func(name string, qtype uint16) netip.Addr {
			addr, _ := netip.AddrFromSlice(fakeAnswer(t, app, name, qtype))
			return addr.Unmap()
		},
		connect: func(dst netip.AddrPort) {
			conn, err := app.DialTCP(context.Background(), dst)
			if err != nil {
				t.Fatalf("dial %s: %v", dst, err)
			}
			t.Cleanup(func() { _ = conn.Close() })
		},
		send: func(dst netip.AddrPort) {
			pc, err := app.DialUDP(dst)
			if err != nil {
				t.Fatalf("dial udp %s: %v", dst, err)
			}
			t.Cleanup(func() { _ = pc.Close() })
			_, _ = pc.WriteTo([]byte("datagram"), net.UDPAddrFromAddrPort(dst))
		},
		end: run.close,
	}
}

type fakeSessionPacket struct{ from net.Addr }

func (fakeSessionPacket) Data() []byte                                { return []byte("datagram") }
func (fakeSessionPacket) WriteBack(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (fakeSessionPacket) Drop()                                       {}
func (p fakeSessionPacket) LocalAddr() net.Addr                       { return p.from }

func mihomoFakeSession(t *testing.T, socksPort int, dns dnsconfig.Config) fakeSession {
	t.Helper()
	// mihomo answers no AAAA on a machine without IPv6, which a CI runner is.
	t.Setenv("SKIP_SYSTEM_IPV6_CHECK", "1")
	inbounds := mihomoconfig.Inbound{Tun: &mihomoconfig.TunInbound{DNS: dns}}
	cfg, err := mihomoconfig.BuildConfig([]string{vlessTestLink}, inbounds, mihomoconfig.Options{}, routing.Profile{})
	if err != nil {
		t.Fatal(err)
	}
	cfg.General.FindProcessMode = process.FindProcessOff
	target := mihomoconfig.Target([]string{vlessTestLink})
	if cfg.Proxies[target], err = adapter.ParseProxy(map[string]any{
		"name": target, "type": "socks5", "server": "127.0.0.1", "port": socksPort, "udp": true,
	}); err != nil {
		t.Fatal(err)
	}
	applyMihomoConfig(cfg, inbounds, false, routing.Profile{}, true)
	source := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 40000}
	return fakeSession{
		fakeFor: func(name string, qtype uint16) netip.Addr {
			q := new(D.Msg)
			q.SetQuestion(name+".", qtype)
			query, _ := q.Pack()
			raw, err := resolver.RelayDnsPacket(context.Background(), query, make([]byte, 4096))
			if err != nil {
				t.Fatalf("resolve %s: %v", name, err)
			}
			answer := new(D.Msg)
			if err := answer.Unpack(raw); err != nil || len(answer.Answer) == 0 {
				t.Fatalf("resolve %s: %v, %v", name, answer, err)
			}
			switch record := answer.Answer[0].(type) {
			case *D.A:
				return netip.AddrFrom4([4]byte(record.A.To4()))
			case *D.AAAA:
				return netip.AddrFrom16([16]byte(record.AAAA))
			}
			return netip.Addr{}
		},
		connect: func(dst netip.AddrPort) {
			local, engine := net.Pipe()
			t.Cleanup(func() { _ = local.Close() })
			go mihomoTunnel.Tunnel.HandleTCPConn(engine, &C.Metadata{
				NetWork: C.TCP, Type: C.TUN, DstIP: dst.Addr(), DstPort: dst.Port(),
				SrcIP: netip.MustParseAddr("198.18.0.1"), SrcPort: 40000,
			})
		},
		send: func(dst netip.AddrPort) {
			source.Port++
			packet, metadata := inbound.NewPacket(socks5.ParseAddrToSocksAddr(net.UDPAddrFromAddrPort(dst)), fakeSessionPacket{from: source}, C.TUN)
			mihomoTunnel.Tunnel.HandleUDPPacket(packet, metadata)
		},
		end: mihomoTeardown,
	}
}

// An app keeps the address a name was answered with. The name is what the next
// session's server is asked for, whichever engine runs it, whether its own DNS
// mode gives out fake addresses or not, and however many sessions lie between.
func TestAFakeAddressKeptFromAnEarlierSessionReachesItsName(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	fakeIP := dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"127.0.0.1:1"}}
	fakeIPv4Only := fakeIP
	fakeIPv4Only.DisableIPv6 = true
	realIP := dnsconfig.Config{Mode: dnsconfig.ModeNormal, Servers: []string{"127.0.0.1:1"}}
	type session struct {
		what  string
		start func(*testing.T, int, dnsconfig.Config) fakeSession
		dns   dnsconfig.Config
	}
	xray, mihomo := session{"xray", xrayFakeSession, fakeIP}, session{"mihomo", mihomoFakeSession, fakeIP}
	for _, sessions := range [][]session{
		{xray, xray},
		{mihomo, mihomo},
		{xray, mihomo},
		{mihomo, xray},
		{xray, mihomo, xray},
		{mihomo, xray, mihomo},
		{xray, {"xray with real addresses", xrayFakeSession, realIP}},
		{mihomo, {"mihomo with real addresses", mihomoFakeSession, realIP}},
		{xray, {"mihomo with real addresses", mihomoFakeSession, realIP}, xray},
		{mihomo, {"xray with real addresses", xrayFakeSession, realIP}, mihomo},
		{xray, {"xray without IPv6", xrayFakeSession, fakeIPv4Only}},
		{mihomo, {"mihomo without IPv6", mihomoFakeSession, fakeIPv4Only}},
	} {
		what := sessions[0].what
		for _, next := range sessions[1:] {
			what += " to " + next.what
		}
		t.Run(what, func(t *testing.T) {
			socksPort, asked := namingSocks(t)
			first := sessions[0].start(t, socksPort, sessions[0].dns)
			kept := map[string]netip.Addr{
				"kept-four.test": first.fakeFor("kept-four.test", D.TypeA),
				"kept-six.test":  first.fakeFor("kept-six.test", D.TypeAAAA),
			}
			first.end()
			for i, next := range sessions[1:] {
				current := next.start(t, socksPort, next.dns)
				t.Cleanup(current.end)
				for name, addr := range kept {
					if addr.Is4() != (name == "kept-four.test") {
						t.Fatalf("%s was given %s", name, addr)
					}
					current.connect(netip.AddrPortFrom(addr, 443))
					requireAsked(t, asked, "tcp:"+name)
					current.send(netip.AddrPortFrom(addr, 443))
					requireAsked(t, asked, "udp:"+name)
				}
				if next.dns.FakeIP() {
					if fresh := current.fakeFor("fresh.test", D.TypeA); fresh == kept["kept-four.test"] {
						t.Fatalf("%s was given out again", fresh)
					}
					if sessions[0].what == next.what && current.fakeFor("kept-four.test", D.TypeA) != kept["kept-four.test"] {
						t.Fatal("a name given an address before was given another")
					}
				}
				if i < len(sessions)-2 {
					current.end()
				}
			}
		})
	}
}

// A liveness reset applies the session's config again over the running one.
func TestFakeAddressesOutliveAReloadOfMihomo(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	dns := dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"127.0.0.1:1"}}
	socksPort, asked := namingSocks(t)
	xray := xrayFakeSession(t, socksPort, dns)
	ofXray := xray.fakeFor("xray.test", D.TypeA)
	xray.end()
	t.Cleanup(mihomoTeardown)
	ofMihomo := mihomoFakeSession(t, socksPort, dns).fakeFor("mihomo.test", D.TypeA)
	reloaded := mihomoFakeSession(t, socksPort, dns)
	reloaded.connect(netip.AddrPortFrom(ofXray, 443))
	requireAsked(t, asked, "tcp:xray.test")
	reloaded.connect(netip.AddrPortFrom(ofMihomo, 443))
	requireAsked(t, asked, "tcp:mihomo.test")
}

func requireNextAsked(t *testing.T, asked <-chan string) string {
	t.Helper()
	select {
	case got := <-asked:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("the server was asked for nothing more")
		return ""
	}
}

func requireAsked(t *testing.T, asked <-chan string, want string) {
	t.Helper()
	var seen []string
	for deadline := time.After(5 * time.Second); ; {
		select {
		case got := <-asked:
			if got == want {
				return
			}
			seen = append(seen, got)
		case <-deadline:
			t.Fatalf("the server was asked for %v, want %s", seen, want)
		}
	}
}
