//go:build !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
)

// datagramSocks answers every name asked through it with 127.0.0.1, and passes
// datagrams on to where they go.
func datagramSocks(t *testing.T) (port int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go serveDatagramSocks(client)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func serveDatagramSocks(client net.Conn) {
	defer client.Close()
	greeting, command := make([]byte, 2), make([]byte, 3)
	if _, err := io.ReadFull(client, greeting); err != nil {
		return
	}
	_, _ = io.CopyN(io.Discard, client, int64(greeting[1]))
	_, _ = client.Write([]byte{5, 0})
	if _, err := io.ReadFull(client, command); err != nil {
		return
	}
	if _, err := socks5.ReadAddr0(client); err != nil {
		return
	}
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer relay.Close()
	_, _ = client.Write(append([]byte{5, 0, 0}, socks5.ParseAddr(relay.LocalAddr().String())...))
	if command[1] == socks5.CmdConnect {
		answerNames(client)
		return
	}
	go func() {
		var app net.Addr
		datagram := make([]byte, 2048)
		for {
			n, from, err := relay.ReadFrom(datagram)
			if err != nil {
				return
			}
			if to, payload, err := socks5.DecodeUDPPacket(datagram[:n]); app == nil || from.String() == app.String() {
				if app = from; err == nil {
					_, _ = relay.WriteTo(payload, to.UDPAddr())
				}
			} else if packed, err := socks5.EncodeUDPPacket(socks5.ParseAddrToSocksAddr(from), datagram[:n]); err == nil {
				_, _ = relay.WriteTo(packed, app)
			}
		}
	}()
	_, _ = io.Copy(io.Discard, client)
}

// answerNames gives every name the address 127.0.0.1.
func answerNames(client net.Conn) {
	asked := &D.Conn{Conn: client}
	for {
		query, err := asked.ReadMsg()
		if err != nil {
			return
		}
		answer := new(D.Msg).SetReply(query)
		if query.Question[0].Qtype == D.TypeA {
			header := D.RR_Header{Name: query.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60}
			answer.Answer = []D.RR{&D.A{Hdr: header, A: net.IPv4(127, 0, 0, 1)}}
		}
		_ = asked.WriteMsg(answer)
	}
}

// hopTunnel does for a server of mihomo's what datagramSocks does by itself.
type hopTunnel struct {
	mu      sync.Mutex
	sockets map[string]net.PacketConn
}

func (h *hopTunnel) HandleTCPConn(client net.Conn, _ *C.Metadata) {
	defer client.Close()
	answerNames(client)
}

func (h *hopTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	defer packet.Drop()
	h.mu.Lock()
	defer h.mu.Unlock()
	flow := packet.LocalAddr().String()
	socket := h.sockets[flow]
	if socket == nil {
		var err error
		if socket, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			return
		}
		h.sockets[flow] = socket
		go func() {
			datagram := make([]byte, 2048)
			for {
				n, from, err := socket.ReadFrom(datagram)
				if err != nil {
					return
				}
				_, _ = packet.WriteBack(datagram[:n], from)
			}
		}()
	}
	_, _ = socket.WriteTo(packet.Data(), metadata.UDPAddr())
}

func (h *hopTunnel) NatTable() C.NatTable { return nil }

// quicHop is a server whose one connection carries all the flows through it,
// and the settings that reach it.
func quicHop(t *testing.T, kind, certificate, key string) map[string]any {
	t.Helper()
	const user = "6f1b1e1e-0000-4000-8000-000000000002"
	tunnel := &hopTunnel{sockets: map[string]net.PacketConn{}}
	port, err := loopbackport.Retry(func(port int) error {
		base := inbound.BaseOption{NameStr: "hop", Listen: "127.0.0.1", Port: strconv.Itoa(port)}
		var server C.InboundListener
		var err error
		if kind == "tuic" {
			server, err = inbound.NewTuic(&inbound.TuicOption{BaseOption: base, Certificate: certificate, PrivateKey: key,
				Users: map[string]string{user: "x"}, ALPN: []string{"h3"}})
		} else {
			server, err = inbound.NewHysteria2(&inbound.Hysteria2Option{BaseOption: base, Certificate: certificate, PrivateKey: key,
				Users: map[string]string{"user": "x"}, ALPN: []string{"h3"}})
		}
		if err != nil {
			return err
		}
		if err := server.Listen(tunnel); err != nil {
			return err
		}
		t.Cleanup(func() { _ = server.Close() })
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tunnel.mu.Lock()
		defer tunnel.mu.Unlock()
		for _, socket := range tunnel.sockets {
			_ = socket.Close()
		}
	})
	settings := map[string]any{"type": kind, "server": "127.0.0.1", "port": port, "password": "x", "skip-cert-verify": true}
	if kind == "tuic" {
		settings["uuid"] = user
	}
	return settings
}

// A stop and a reset end the connection to a TUIC server, and what they end
// leaves memory.
func TestMihomoTUIC_EndsWithItsSession(t *testing.T) {
	skipWhereMihomoRaces(t)
	certificate, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(certificate), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	server, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h3"}},
		&quic.Config{EnableDatagrams: true, MaxIncomingStreams: 100, MaxIncomingUniStreams: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	for version, login := range map[string]map[string]any{
		"4": {"token": "x", "fast-open": true},
		"5": {"uuid": "6f1b1e1e-0000-4000-8000-000000000001", "password": "x"},
	} {
		for _, hop := range []string{"", "socks5", "tuic", "hysteria2"} {
			for _, reset := range []bool{false, true} {
				t.Run(fmt.Sprintf("version %s/by name behind a hop %q/reset %v", version, hop, reset), func(t *testing.T) {
					mihomoTestHome(t)
					t.Cleanup(mihomoTeardown)
					t.Cleanup(func() { applyGeoAssetsDir("") })
					exit := map[string]any{"type": "tuic", "server": "127.0.0.1", "port": server.Addr().(*net.UDPAddr).Port, "skip-cert-verify": true}
					for option, value := range login {
						exit[option] = value
					}
					path := []map[string]any{exit}
					if hop != "" {
						exit["server"] = "exit.example"
					}
					switch hop {
					case "":
					case "socks5":
						path = append(path, map[string]any{"type": "socks5", "server": "127.0.0.1", "port": datagramSocks(t)})
					default:
						path = append(path, quicHop(t, hop, certificate, key))
					}
					document, _ := json.Marshal(path)
					link, err := documentlink.Encode(documentlink.Mihomo, "", document)
					if err != nil {
						t.Fatal(err)
					}
					held := func() (held func() bool) {
						run := newMihomoRun(&engineSession{links: strings.Fields(link), opts: engineOpts{
							geoAssetsDir: mihomoHomeDir, dns: dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"9.9.9.9"}},
						}})
						run.inbound = mihomoTunnelInbound(&run.session.opts.dns, true)
						if err := run.build(); err != nil {
							t.Fatal(err)
						}
						detachProxyInbound(run.config)
						run.begin(nil)
						session, config := weak.Make(run), weak.Make(run.config)
						if reset {
							t.Cleanup(run.close)
							held = func() bool { return config.Value() != nil }
						} else {
							defer run.close()
							held = func() bool { return session.Value() != nil }
						}
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						stream := udpTestMetadata()
						stream.NetWork = C.TCP
						if _, err := run.config.Proxies[run.exit[0]].DialContext(ctx, stream); err != nil {
							t.Fatal(err)
						}
						streams, err := server.Accept(ctx)
						if err != nil {
							t.Fatal(err)
						}
						if _, err := run.config.Proxies[run.exit[0]].ListenPacketContext(ctx, udpTestMetadata()); err != nil {
							t.Fatal(err)
						}
						datagrams, err := server.Accept(ctx)
						if err != nil {
							t.Fatal(err)
						}
						if reset {
							run.resetConnections()
						} else {
							run.close()
						}
						for _, connection := range []*quic.Conn{streams, datagrams} {
							select {
							case <-connection.Context().Done():
							case <-time.After(3 * time.Second):
								t.Error("the connection to the server is still up")
							}
						}
						return held
					}()
					for deadline := time.Now().Add(20 * time.Second); held(); runtime.GC() {
						if time.Now().After(deadline) {
							t.Fatal("what ended is still held")
						}
						time.Sleep(10 * time.Millisecond)
					}
				})
			}
		}
	}
}
