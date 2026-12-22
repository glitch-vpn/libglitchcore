//go:build integration

package smoke

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// ownListenerName is a name the session's hosts table leads to the loopback.
const ownListenerName = "own-listener.example"

// startOwnListenerSession starts a proxy session under a routing of opts, and
// has its events carry the engine's log.
func startOwnListenerSession(t *testing.T, engine string, opts map[string]string) (port int, ev *eventLog) {
	t.Helper()
	core.ApplyStatusVerbosity(2)
	t.Cleanup(func() { core.ApplyStatusVerbosity(-1) })
	ev = captureEvents(t)
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Own", testUUID, startVlessServer(t))
	opts["resolveExternalIp"] = "0"
	port = startEngineInProxyMode(t, engine, link, opts, ownListenerDNS())
	ev.waitFor(t, core.EngineConnected, 30*time.Second)
	return port, ev
}

func ownListenerDNS() *dnsconfig.Config {
	return &dnsconfig.Config{Servers: []string{"127.0.0.1"}, Hosts: map[string][]string{
		ownListenerName: {"127.0.0.1"}, "localhost": {"127.0.0.1"},
	}}
}

// refusals counts the dials the engine's log says were refused for leading to
// the session's own listener.
func refusals(ev *eventLog) int {
	n := 0
	for _, line := range ev.all(core.LogEvent) {
		if strings.Contains(line, "the session's own proxy listener") {
			n++
		}
	}
	return n
}

func waitRefusal(t *testing.T, ev *eventLog, before int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); refusals(ev) == before; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the engine did not refuse the dial as one to its own listener")
		}
	}
}

// countConnections listens on another loopback address of the port and counts
// who comes.
func countConnections(t *testing.T, host string, port int) *atomic.Int32 {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("nothing counts the connections to %s: %v", host, err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var reached atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			_ = conn.Close()
		}
	}()
	return &reached
}

// A direct connection through the proxy to the proxy's own address is refused,
// however it is asked for and whatever names the address: nothing comes back from the
// listener through itself, and nothing is dialed on the other loopback
// addresses of its port.
func TestSmoke_ProxyRefusesAConnectionToItself(t *testing.T) {
	core.Initialize()
	hosts := []string{
		"127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::",
		"localhost", "LOCALHOST", ownListenerName, strings.ToUpper(ownListenerName),
	}
	for _, engine := range smokeEngines {
		for _, login := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/login=%v", engine, login), func(t *testing.T) {
				user, pass, method := "", "", byte(0)
				if login {
					user, pass, method = proxyTestUser, proxyTestPass, 2
				}
				port, ev := startOwnListenerSession(t, engine, map[string]string{
					"routingMode": "direct-all", "proxyUser": user, "proxyPass": pass,
				})
				others := []*atomic.Int32{countConnections(t, "127.0.0.2", port), countConnections(t, "::1", port)}
				authorization := ""
				if login {
					authorization = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) + "\r\n"
				}
				for _, host := range hosts {
					// The socket is the same however the request came, so the other
					// spellings are asked for in one way.
					everyWay := host == "127.0.0.1" || host == ownListenerName
					if login && !everyWay {
						continue
					}
					address := net.JoinHostPort(host, strconv.Itoa(port))
					// The engine answers the request before it dials, so before is read
					// ahead of the request.
					assertRefused := func(t *testing.T, conn net.Conn, before int) {
						t.Helper()
						// The listener would answer this greeting with its method.
						_, _ = conn.Write([]byte{5, 1, method})
						if answer, err := io.ReadAll(conn); len(answer) != 0 || isTimeout(err) {
							t.Errorf("%s was reached or left hanging: %v, %v", address, answer, err)
						}
						waitRefusal(t, ev, before)
					}
					t.Run("SOCKS5 "+host, func(t *testing.T) {
						conn := dialProxy(t, port)
						_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
						before := refusals(ev)
						socksRequest(t, conn, user, pass, 1, host, port)
						assertRefused(t, conn, before)
					})
					if !everyWay {
						continue
					}
					t.Run("CONNECT "+host, func(t *testing.T) {
						conn := dialProxy(t, port)
						_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
						before := refusals(ev)
						_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", address, address, authorization)
						head := make([]byte, 0, 128)
						for !strings.HasSuffix(string(head), "\r\n\r\n") {
							next := make([]byte, 1)
							if _, err := io.ReadFull(conn, next); err != nil {
								t.Fatalf("CONNECT answered %q, %v", head, err)
							}
							head = append(head, next...)
						}
						assertRefused(t, conn, before)
					})
					t.Run("HTTP "+host, func(t *testing.T) {
						before := refusals(ev)
						// Reached, the listener answers a request with no login
						// 407 and one for its own path 400.
						status, _, err := httpFetch(port, user, pass, "http://"+address+"/")
						if err == nil && status != http.StatusBadGateway && status != http.StatusServiceUnavailable {
							t.Errorf("%s answered %d", address, status)
						}
						if isTimeout(err) {
							t.Errorf("%s left hanging: %v", address, err)
						}
						waitRefusal(t, ev, before)
					})
				}
				for _, reached := range others {
					if n := reached.Load(); n != 0 {
						t.Errorf("another loopback address of the port was dialed %d times", n)
					}
				}
			})
		}
	}
}

func isTimeout(err error) bool {
	timeout, ok := err.(net.Error)
	return ok && timeout.Timeout()
}

// mihomo's listener carries UDP when it has no login. A datagram inside one to
// the listener itself is not relayed a second time. xray listens for UDP on a
// port of each association's own, never on the listener's.
func TestSmoke_MihomoRefusesADatagramToItself(t *testing.T) {
	if !slices.Contains(smokeEngines, "mihomo") {
		t.Skip("no mihomo in this composition")
	}
	core.Initialize()
	port, _ := startOwnListenerSession(t, "mihomo", map[string]string{
		"routingTiers": `[{"direct":["full:` + ownListenerName + `"]}]`,
	})
	relay := fmt.Sprintf("127.0.0.1:%d", port)
	echo := udpEchoServer(t)
	inner := socksUDPDatagram(echo, []byte("udp-probe"))
	if !udpEchoes(relay, inner) {
		t.Fatal("the proxy relayed no UDP; the probe cannot tell a refusal")
	}
	outer := append([]byte{0, 0, 0, 3, byte(len(ownListenerName))}, ownListenerName...)
	outer = append(binary.BigEndian.AppendUint16(outer, uint16(port)), inner...)
	if udpEchoes(relay, outer) {
		t.Fatal("a datagram to the listener came back in through it")
	}
}

// xray refuses its own listener as a server too, at the dial: the start asks
// nobody what the server's name leads to. The system's resolver answers it, and
// "localhost." is a name to the start that every machine leads to the loopback.
func TestSmoke_XrayRefusesAServerWhoseNameLeadsToItself(t *testing.T) {
	if !slices.Contains(smokeEngines, "xray") {
		t.Skip("no xray in this composition")
	}
	core.Initialize()
	core.ApplyStatusVerbosity(2)
	t.Cleanup(func() { core.ApplyStatusVerbosity(-1) })
	ev := captureEvents(t)
	port := freePort(t)
	startEngineInProxyModeOn(t, "xray", fmt.Sprintf("socks5://localhost.:%d#Self", port), port)
	ev.waitFor(t, core.EngineConnected, 30*time.Second)
	before := refusals(ev)
	conn := dialProxy(t, port)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	socksRequest(t, conn, "", "", 1, "203.0.113.7", 80)
	_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	waitRefusal(t, ev, before)
}

// A server written as the session's own listener fails the start with the reason
// a taken port has, whether it is the session's or one a route names.
func TestSmoke_ProxyRefusesItsOwnListenerAsServer(t *testing.T) {
	core.Initialize()
	for _, engine := range smokeEngines {
		for _, host := range []string{"127.0.0.1", "LOCALHOST"} {
			for _, routed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/routed=%v", engine, host, routed), func(t *testing.T) {
					ev := captureEvents(t)
					port := freePort(t)
					link := fmt.Sprintf("socks5://%s:%d#Self", host, port)
					opts := map[string]string{
						"proxyPort": strconv.Itoa(port), "geoAssetsDir": smokeAssetDir, "resolveExternalIp": "0",
					}
					if routed {
						opts["routingTiers"] = `[{"routes":[{"to":"self","match":["full:routed.example"]}]}]`
						opts["routingTargets"] = `{"version":1,"servers":[{"id":"self","link":"` + link + `"}]}`
						link = fmt.Sprintf("socks5://%s:%d#Other", host, freePort(t))
					}
					core.EngineStart(engine, core.EngineStartRequest{Config: link, Opts: opts, DNS: "1.1.1.1"})
					t.Cleanup(func() { stopEngine(t, engine) })
					want := fmt.Sprintf("[%s] Port in use: 127.0.0.1:%d", proxyEngineName(engine), port)
					if got := ev.waitFor(t, core.EngineError, 20*time.Second); got != want {
						t.Fatalf("reason %q, want %q", got, want)
					}
					assertNothingRuns(t)
				})
			}
		}
	}
}
