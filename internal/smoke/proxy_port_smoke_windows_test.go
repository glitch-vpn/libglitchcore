//go:build integration

package smoke

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"golang.org/x/sys/windows"
)

func TestSmoke_ProxyPortRejectsWindowsWildcardHolders(t *testing.T) {
	core.Initialize()
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			for _, c := range []struct {
				name, host, tcp, udp string
			}{
				{"IPv4", "0.0.0.0", "tcp4", "udp4"},
				{"dual stack", "::", "tcp", "udp"},
			} {
				for _, opt := range []struct {
					name  string
					value int
				}{
					{"default", 0}, {"reuse", windows.SO_REUSEADDR}, {"exclusive", ^windows.SO_REUSEADDR},
				} {
					for _, network := range []string{c.tcp, c.udp} {
						if engine == "xray" && network == c.udp {
							continue // Xray's UDP associations use ephemeral ports.
						}
						t.Run(c.name+"/"+opt.name+"/"+network, func(t *testing.T) {
							port := freePort(t)
							addr := net.JoinHostPort(c.host, strconv.Itoa(port))
							lc := windowsSocketOption(opt.value)
							var receive func()
							if network == c.tcp {
								l, err := lc.Listen(context.Background(), network, addr)
								if err != nil {
									t.Fatal(err)
								}
								defer l.Close()
								receive = func() {
									_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
									conn, err := l.Accept()
									if err != nil {
										t.Fatalf("holder did not accept loopback connection: %v", err)
									}
									_ = conn.Close()
								}
							} else {
								l, err := lc.ListenPacket(context.Background(), network, addr)
								if err != nil {
									t.Fatal(err)
								}
								defer l.Close()
								receive = func() {
									_ = l.SetReadDeadline(time.Now().Add(time.Second))
									var packet [1]byte
									if _, _, err := l.ReadFrom(packet[:]); err != nil {
										t.Fatalf("holder did not receive loopback datagram: %v", err)
									}
								}
							}
							loopback := net.JoinHostPort(loopbackport.Address, strconv.Itoa(port))
							want := fmt.Sprintf("[%s] Port in use: %s", proxyEngineName(engine), loopback)
							if got := startProxyExpectingError(t, captureEvents(t), engine, port, nil); got != want {
								t.Fatalf("failure = %q, want %q", got, want)
							}
							assertNothingRuns(t)
							conn, err := net.DialTimeout(network[:3]+"4", loopback, time.Second)
							if err != nil {
								t.Fatal(err)
							}
							defer conn.Close()
							if network == c.udp {
								if _, err := conn.Write([]byte{1}); err != nil {
									t.Fatal(err)
								}
							}
							receive()
						})
					}
				}
			}
		})
	}
}

// What shares no address with 127.0.0.1 is no conflict: another loopback
// address, [::1], an IPv6-only wildcard, and another program's outgoing
// connection that has the same local port.
func TestSmoke_ProxyPortIgnoresWindowsSocketsThatShareNothingWithLoopback(t *testing.T) {
	core.Initialize()
	type holder struct{ name, network, host string }
	listeners := []holder{
		{"127.0.0.2", "tcp4", "127.0.0.2"}, {"[::1]", "tcp6", "::1"}, {"IPv6-only wildcard", "tcp6", "::"},
		{"UDP 127.0.0.2", "udp4", "127.0.0.2"}, {"UDP [::1]", "udp6", "::1"}, {"UDP IPv6-only wildcard", "udp6", "::"},
	}
	for _, engine := range smokeEngines {
		var cases []holder
		for _, h := range listeners {
			if engine == "xray" && h.network[:3] == "udp" {
				continue // Xray's UDP associations use ephemeral ports.
			}
			cases = append(cases, h)
		}
		cases = append(cases, holder{"outgoing connection", "", "127.0.0.3"})
		for _, h := range cases {
			t.Run(engine+"/"+h.name, func(t *testing.T) {
				ev := captureEvents(t)
				port := freePort(t)
				addr := net.JoinHostPort(h.host, strconv.Itoa(port))
				switch {
				case h.network == "":
					server, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer server.Close()
					dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(h.host), Port: port}}
					conn, err := dialer.Dial("tcp4", server.Addr().String())
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
				case h.network[:3] == "tcp":
					l, err := net.Listen(h.network, addr)
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
				default:
					l, err := net.ListenPacket(h.network, addr)
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
				}
				link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Neighbour", testUUID, startVlessServer(t))
				startEngineInProxyModeOn(t, engine, link, port)
				for end := time.Now().Add(30 * time.Second); len(ev.all(core.EngineConnected)) == 0; time.Sleep(20 * time.Millisecond) {
					if failures := ev.all(core.EngineError); len(failures) > 0 {
						t.Fatalf("a socket sharing nothing with 127.0.0.1 stopped the start: %s", failures[len(failures)-1])
					}
					if time.Now().After(end) {
						t.Fatal("the start reported neither Connected nor a failure")
					}
				}
			})
		}
	}
}

func TestSmoke_ProxyPortIsExclusiveOnWindows(t *testing.T) {
	core.Initialize()
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			ev := captureEvents(t)
			upstream := startVlessServer(t)
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Exclusive", testUUID, upstream)
			port := freePort(t)
			startEngineInProxyModeOn(t, engine, link, port)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
			address := net.JoinHostPort(loopbackport.Address, strconv.Itoa(port))
			lc := windowsSocketOption(windows.SO_REUSEADDR)
			if l, err := lc.Listen(context.Background(), "tcp4", address); err == nil {
				l.Close()
				t.Error("SO_REUSEADDR could bind the proxy's TCP address")
			} else if !loopbackport.AddressInUse(err) {
				t.Fatal(err)
			}
			if engine == "mihomo" {
				if l, err := lc.ListenPacket(context.Background(), "udp4", address); err == nil {
					l.Close()
					t.Error("SO_REUSEADDR could bind the proxy's UDP address")
				} else if !loopbackport.AddressInUse(err) {
					t.Fatal(err)
				}
			}
		})
	}
}

func windowsSocketOption(option int) net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		if option == 0 {
			return nil
		}
		var sockErr error
		if err := conn.Control(func(fd uintptr) {
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, option, 1)
		}); err != nil {
			return err
		}
		return sockErr
	}}
}
