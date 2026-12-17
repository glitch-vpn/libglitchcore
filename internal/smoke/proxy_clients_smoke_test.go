//go:build integration

package smoke

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

// A connection a client keeps over the stop is closed with the session, on
// both engines: nothing serves it once the port is given back.
func TestSmoke_ProxyClosesTheClientsOfAnEndedSession(t *testing.T) {
	core.Initialize()
	core.ApplyStatusVerbosity(2)
	t.Cleanup(func() { core.ApplyStatusVerbosity(-1) })
	echo := echoBody(t, "clients-of-an-ended-session")
	echoHost := strings.TrimPrefix(echo.URL, "http://")
	_, echoPortText, _ := net.SplitHostPort(echoHost)
	echoPort, _ := strconv.Atoi(echoPortText)
	for _, engine := range smokeEngines {
		t.Run(engine+"/HTTP connection kept alive", func(t *testing.T) {
			ev := captureEvents(t)
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Kept", testUUID, startVlessServer(t))
			port := freePort(t)
			startProxySession(t, ev, engine, link, port, "proxyUser", "kept-user", "proxyPass", "kept-pass")
			conn := dialProxy(t, port)
			reader := bufio.NewReader(conn)
			basic := base64.StdEncoding.EncodeToString([]byte("kept-user:kept-pass"))
			ask := func() error {
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := fmt.Fprintf(conn, "GET %s/ HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic %s\r\n\r\n", echo.URL, echoHost, basic); err != nil {
					return err
				}
				resp, err := http.ReadResponse(reader, nil)
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				if _, err := io.Copy(io.Discard, resp.Body); err != nil {
					return err
				}
				if resp.StatusCode != http.StatusOK {
					return fmt.Errorf("status %d", resp.StatusCode)
				}
				return nil
			}
			if err := ask(); err != nil {
				t.Fatalf("a request in the session: %v", err)
			}
			stopProxySession(t, ev, engine)
			if err := ask(); err == nil {
				t.Fatal("a kept connection was answered after the session ended")
			}
		})
		t.Run(engine+"/SOCKS5 tunnel", func(t *testing.T) {
			ev := captureEvents(t)
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Tunnel", testUUID, startVlessServer(t))
			port := freePort(t)
			startProxySession(t, ev, engine, link, port)
			conn := dialProxy(t, port)
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			socksConnectTo(t, conn, echoPort)
			stopProxySession(t, ev, engine)
			assertClosed(t, conn, closeWithin(engine))
		})
		t.Run(engine+"/SOCKS5 UDP association", func(t *testing.T) {
			ev := captureEvents(t)
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Associate", testUUID, startVlessServer(t))
			port := freePort(t)
			startProxySession(t, ev, engine, link, port)
			target := startUDPEcho(t)
			control := dialProxy(t, port)
			_ = control.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := control.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(control, make([]byte, 2)); err != nil {
				t.Fatal(err)
			}
			if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 10)
			if _, err := io.ReadFull(control, reply); err != nil || reply[1] != 0 {
				t.Fatalf("UDP ASSOCIATE answered %v, %v", reply, err)
			}
			relay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(reply[8])<<8 | int(reply[9])}
			client, err := net.DialUDP("udp", nil, relay)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			if !udpAnswered(client, target, "in the session") {
				t.Fatal("the association did not carry a datagram in the session")
			}
			stopProxySession(t, ev, engine)
			if udpAnswered(client, target, "after the stop") {
				t.Fatal("an association was answered after the session ended")
			}
			if engine == "mihomo" {
				assertClosed(t, control, closeWithin(engine))
			}
		})
	}
}

// startUDPEcho answers every datagram with the same bytes.
func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

// udpAnswered sends one datagram to target through the SOCKS5 relay client is
// connected to and reports whether the echo came back.
func udpAnswered(client *net.UDPConn, target *net.UDPAddr, label string) bool {
	datagram := append([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(target.Port >> 8), byte(target.Port)}, "ping "+label...)
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := client.Write(datagram); err != nil {
			return false
		}
		_ = client.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		if n, err := client.Read(make([]byte, 1500)); err == nil && n > 0 {
			return true
		}
	}
	return false
}

func dialProxy(t *testing.T, port int) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// socksConnectTo opens a SOCKS5 tunnel without a login to 127.0.0.1:port.
func socksConnectTo(t *testing.T, conn net.Conn, port int) {
	t.Helper()
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 0 {
		t.Fatalf("CONNECT answered %v, %v", reply, err)
	}
}

// closeWithin is how long after Disconnected an engine may leave a client
// connection open: mihomo's listener is the core's and closes its clients with
// the session, xray ends its own within a moment, and neither carries a byte
// of it in between.
func closeWithin(engine string) time.Duration {
	if engine == "mihomo" {
		return 500 * time.Millisecond
	}
	return 5 * time.Second
}

// assertClosed fails unless the peer closes conn within limit without
// answering a request written to it.
func assertClosed(t *testing.T, conn net.Conn, limit time.Duration) {
	t.Helper()
	_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(make([]byte, 64))
		if n > 0 {
			t.Fatal("a client connection of the ended session was answered")
		}
		if err == nil {
			continue
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			break
		}
		return
	}
	t.Fatalf("a client connection of the ended session is still open after %v", limit)
}
