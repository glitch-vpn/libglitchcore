//go:build integration && !no_mihomo

package smoke

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

// countTunnels passes UDP to the loopback port to, each client from a socket of
// its own, and says how many clients there were: a tunnel is one socket.
func countTunnels(t *testing.T, to int) (port int, tunnels func() int) {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	behind := map[string]*net.UDPConn{}
	t.Cleanup(func() {
		front.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range behind {
			conn.Close()
		}
	})
	passOn := func(client *net.UDPAddr) (*net.UDPConn, error) {
		mu.Lock()
		defer mu.Unlock()
		if conn := behind[client.String()]; conn != nil {
			return conn, nil
		}
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: to})
		if err != nil {
			return nil, err
		}
		behind[client.String()] = conn
		go func() {
			packet := make([]byte, 1<<16)
			for {
				n, err := conn.Read(packet)
				if err != nil {
					return
				}
				_, _ = front.WriteToUDP(packet[:n], client)
			}
		}()
		return conn, nil
	}
	go func() {
		packet := make([]byte, 1<<16)
		for {
			n, client, err := front.ReadFromUDP(packet)
			if err != nil {
				return
			}
			if conn, err := passOn(client); err == nil {
				_, _ = conn.Write(packet[:n])
			}
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).Port, func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(behind)
	}
}

// The server answers only the last tunnel of a pair of keys to greet it, so two
// files at once must not greet it twice.
func TestSmoke_DownloadsOfARelayShareOneTunnel(t *testing.T) {
	core.Initialize()
	for name, c := range map[string]struct{ deviceUAPI, interfaceINI string }{
		"WireGuard": {},
		"AmneziaWG": {awg3SharedUAPI, "Jc = 3\nJmin = 40\nJmax = 70\n" + awg3SharedINI},
	} {
		t.Run(name, func(t *testing.T) {
			tnet, serverPublic, clientPrivate, serverPort := startWireGuardNet(t, c.deviceUAPI, awgServerAddr)
			listener, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(awgServerAddr), Port: 80})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						_, _ = io.Copy(conn, conn)
					}()
				}
			}()
			port, tunnels := countTunnels(t, serverPort)
			info := openRelay(t, "mihomo", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.66.0.2/32\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:%d\n",
				clientPrivate.base64(), c.interfaceINI, serverPublic.base64(), port))
			dialer, err := xproxy.SOCKS5("tcp", relayAddress(info), &xproxy.Auth{User: info.User, Password: info.Password}, xproxy.Direct)
			if err != nil {
				t.Fatal(err)
			}

			var files [2]net.Conn
			for i := range files {
				if files[i], err = dialer.Dial("tcp", awgServerAddr+":80"); err != nil {
					t.Fatal(err)
				}
				defer files[i].Close()
				_ = files[i].SetDeadline(time.Now().Add(20 * time.Second))
			}
			var both sync.WaitGroup
			for i, file := range files {
				content := bytes.Repeat([]byte{byte('a' + i)}, 256<<10)
				both.Add(2)
				go func() {
					defer both.Done()
					_, _ = file.Write(content)
				}()
				go func() {
					defer both.Done()
					got := make([]byte, len(content))
					if _, err := io.ReadFull(file, got); err != nil || !bytes.Equal(got, content) {
						t.Errorf("file %d did not come whole: %v", i, err)
					}
				}()
			}
			both.Wait()
			if n := tunnels(); n != 1 {
				t.Errorf("the server was greeted by %d tunnels, want 1", n)
			}
		})
	}
}
