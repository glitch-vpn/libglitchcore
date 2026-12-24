//go:build integration

package smoke

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

// Proxy mode with credentials carries TCP only, on both engines: SOCKS5 UDP
// cannot be tied to the login, so it is off. Without credentials the proxy is
// open, UDP included - which is also what shows the probe below can see a
// relay at all.
func TestSmoke_ProxyModeCredentialsCoverEverythingItCarries(t *testing.T) {
	core.Initialize()
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			ev := captureEvents(t)
			upstream := startVlessServer(t)
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Udp", testUUID, upstream)
			echo := udpEchoServer(t)

			open := startEngineInProxyMode(t, engine, link, map[string]string{
				"resolveExternalIp": "0",
			}, nil)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
			if !socksUDPRelays(t, open, "", "", echo) {
				t.Fatal("the open proxy relayed no UDP; the probe cannot tell a relay from none")
			}
			stopEngine(t, engine)

			ev = captureEvents(t)
			authed := startEngineInProxyMode(t, engine, link, map[string]string{
				"resolveExternalIp": "0",
				"proxyUser":         "alice",
				"proxyPass":         "secret",
			}, nil)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
			if socksUDPRelays(t, authed, "alice", "secret", echo) {
				t.Fatal("the proxy with credentials relayed UDP")
			}
			if anonymousUDPRelays(t, authed, echo) {
				t.Fatal("the proxy with credentials relayed an anonymous UDP datagram")
			}
		})
	}
}

func udpEchoServer(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(b[:n], from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

// udpSink is a server that never answers.
func udpSink(t *testing.T) (port int) {
	t.Helper()
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	return silent.LocalAddr().(*net.UDPAddr).Port
}

func socksUDPDatagram(dst *net.UDPAddr, payload []byte) []byte {
	b := []byte{0, 0, 0, 1}
	b = append(b, dst.IP.To4()...)
	b = binary.BigEndian.AppendUint16(b, uint16(dst.Port))
	return append(b, payload...)
}

// udpRoundTrip sends a SOCKS5 UDP datagram to relay and reports whether the
// echo came back through it.
func udpRoundTrip(relay string, dst *net.UDPAddr) bool {
	return udpEchoes(relay, socksUDPDatagram(dst, []byte("udp-probe")))
}

func udpEchoes(relay string, datagram []byte) bool {
	c, err := net.Dial("udp", relay)
	if err != nil {
		return false
	}
	defer c.Close()
	b := make([]byte, 2048)
	for i := 0; i < 5; i++ {
		_, _ = c.Write(datagram)
		_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		if n, err := c.Read(b); err == nil && strings.Contains(string(b[:n]), "udp-probe") {
			return true
		}
	}
	return false
}

// socksUDPRelays asks for a UDP association (with credentials when given)
// and, if granted, sends through the relay the server named.
func socksUDPRelays(t *testing.T, port int, user, pass string, dst *net.UDPAddr) bool {
	t.Helper()
	return socksUDPEchoes(t, port, user, pass, socksUDPDatagram(dst, []byte("udp-probe")))
}

// socksUDPEchoes is socksUDPRelays for a datagram that holds udp-probe itself.
func socksUDPEchoes(t *testing.T, port int, user, pass string, datagram []byte) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	method := byte(0)
	if user != "" {
		method = 2
	}
	_, _ = c.Write([]byte{5, 1, method})
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != method {
		t.Fatalf("method reply %v, %v; want %d", reply, err, method)
	}
	if user != "" {
		sub := append([]byte{1, byte(len(user))}, user...)
		sub = append(sub, byte(len(pass)))
		sub = append(sub, pass...)
		_, _ = c.Write(sub)
		if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
			t.Fatalf("the proxy refused its own credentials: %v, %v", reply, err)
		}
	}
	_, _ = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 || rep[3] != 1 {
		return false
	}
	bound := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:10]))}
	if bound.IP.IsUnspecified() {
		bound.IP = net.IPv4(127, 0, 0, 1)
	}
	if bound.Port == 0 {
		bound.Port = port
	}
	return udpEchoes(bound.String(), datagram)
}

func anonymousUDPRelays(t *testing.T, port int, dst *net.UDPAddr) bool {
	t.Helper()
	return udpRoundTrip(fmt.Sprintf("127.0.0.1:%d", port), dst)
}

// A UDP port the proxy names to a client is one no other program can hold. mihomo
// names the listener's own, with a login too, and that one is free again after
// the stop. xray names one of the association's own, and with a login refuses.
func TestSmoke_ProxyNamesNoUDPPortAnotherProgramCanHold(t *testing.T) {
	core.Initialize()
	for _, engine := range smokeEngines {
		for _, login := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/login=%v", engine, login), func(t *testing.T) {
				ev := captureEvents(t)
				link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Udp", testUUID, startVlessServer(t))
				port := freePort(t)
				user, pass := "", ""
				if login {
					user, pass = proxyTestUser, proxyTestPass
				}
				startProxySession(t, ev, engine, link, port, "proxyUser", user, "proxyPass", pass)
				control := dialProxy(t, port)
				_ = control.SetDeadline(time.Now().Add(5 * time.Second))
				reply := socksRequest(t, control, user, pass, 3, "0.0.0.0", 0)
				if login && engine == "xray" {
					if reply[1] != 7 {
						t.Fatalf("reply %d, want 7, command not supported", reply[1])
					}
					return
				}
				if reply[1] != 0 {
					t.Fatalf("reply %d, want success", reply[1])
				}
				relay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(reply[8:10]))}
				if other, err := net.ListenUDP("udp", relay); err == nil {
					_ = other.Close()
					t.Fatalf("the proxy named %s and another program could bind it", relay)
				}
				if own := engine == "mihomo"; (relay.Port == port) != own {
					t.Fatalf("the proxy on %d named the UDP port %d", port, relay.Port)
				} else if !own {
					return // xray closes an association's own port in its own time
				}
				stopProxySession(t, ev, engine)
				other, err := net.ListenUDP("udp", relay)
				if err != nil {
					t.Fatalf("the UDP port is still held after the stop: %v", err)
				}
				_ = other.Close()
			})
		}
	}
}

// socksRequest logs in when user is set, sends a SOCKS5 command and returns the
// reply.
func socksRequest(t *testing.T, conn net.Conn, user, pass string, command byte, host string, port int) []byte {
	t.Helper()
	exchange := func(request []byte, reply []byte) {
		t.Helper()
		if _, err := conn.Write(request); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatal(err)
		}
	}
	answer := make([]byte, 2)
	if user == "" {
		exchange([]byte{5, 1, 0}, answer)
	} else {
		exchange([]byte{5, 1, 2}, answer)
		login := append([]byte{1, byte(len(user))}, user...)
		login = append(append(login, byte(len(pass))), pass...)
		exchange(login, answer)
		if answer[1] != 0 {
			t.Fatalf("the proxy refused its own login: %v", answer)
		}
	}
	request := []byte{5, command, 0}
	if address, err := netip.ParseAddr(host); err != nil {
		request = append(append(request, 3, byte(len(host))), host...)
	} else if address.Is4() {
		request = append(append(request, 1), address.AsSlice()...)
	} else {
		request = append(append(request, 4), address.AsSlice()...)
	}
	reply := make([]byte, 10)
	exchange(binary.BigEndian.AppendUint16(request, uint16(port)), reply)
	return reply
}
