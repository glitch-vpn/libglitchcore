//go:build integration

package smoke

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// Made-up login of a proxy session; the password is longer than any run
// logfmt.Scrub takes for key material on its own.
const (
	proxyTestUser = "porter-6f2a"
	proxyTestPass = "Wq7ZkX2mNp4Rv9TbYc1HdLs8"
)

func proxyEngineName(engine string) string {
	if engine == "xray" {
		return "Xray"
	}
	return engine
}

// startProxyExpectingError starts a proxy-mode session on port and returns the
// status text of its failure.
func startProxyExpectingError(t *testing.T, ev *eventLog, engine string, port int, opts map[string]string) string {
	t.Helper()
	before := len(ev.all(core.EngineError))
	connected := len(ev.all(core.EngineConnected))
	all := map[string]string{
		"proxyPort":         strconv.Itoa(port),
		"geoAssetsDir":      smokeAssetDir,
		"resolveExternalIp": "0",
	}
	for k, v := range opts {
		all[k] = v
	}
	upstream := startVlessServer(t)
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Taken", testUUID, upstream)
	_ = core.EngineStart(engine, core.EngineStartRequest{Config: link, DNS: "1.1.1.1", Opts: all})
	if !ev.waitForNew(t, core.EngineError, before, 20*time.Second) {
		stopEngine(t, engine)
		t.Fatalf("%s reported no failure for a port another socket holds", engine)
	}
	if got := len(ev.all(core.EngineConnected)); got != connected {
		t.Fatalf("%s reported Connected for a port it does not hold", engine)
	}
	errs := ev.all(core.EngineError)
	return errs[len(errs)-1]
}

func assertNothingRuns(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for core.ActiveEngineID() != "" && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if id := core.ActiveEngineID(); id != "" {
		t.Fatalf("%s still runs after a failed start", id)
	}
}

// A port another program holds ends the start with a reason of its own and
// leaves nothing running: mihomo only logs a failed bind, and a caller that
// reads Connected would see a session with nothing listening.
func TestSmoke_ProxyPortTakenFailsTheStart(t *testing.T) {
	core.Initialize()
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			ev := captureEvents(t)
			want := fmt.Sprintf("[%s] Port in use: 127.0.0.1:", proxyEngineName(engine))

			t.Run("TCP held", func(t *testing.T) {
				port := freePort(t)
				held, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err != nil {
					t.Fatal(err)
				}
				defer held.Close()
				got := startProxyExpectingError(t, ev, engine, port, map[string]string{
					"proxyUser": "taken-start-user", "proxyPass": "failed-start-pass",
				})
				if got != want+strconv.Itoa(port) {
					t.Fatalf("reason %q, want %q", got, want+strconv.Itoa(port))
				}
				assertNothingRuns(t)
				if got := logfmt.Scrub("taken-start-user failed-start-pass"); got != "[redacted] [redacted]" {
					t.Errorf("redaction after a failed start = %q", got)
				}
			})

			t.Run("UDP held", func(t *testing.T) {
				if engine == "xray" {
					t.Skip("xray binds the port on TCP alone and relays UDP on ports of its own")
				}
				port := freePort(t)
				held, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err != nil {
					t.Fatal(err)
				}
				defer held.Close()
				got := startProxyExpectingError(t, ev, engine, port, nil)
				if got != want+strconv.Itoa(port) {
					t.Fatalf("reason %q, want %q", got, want+strconv.Itoa(port))
				}
				assertNothingRuns(t)
			})

			t.Run("the port is free again after the failure", func(t *testing.T) {
				port := freePort(t)
				held, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err != nil {
					t.Fatal(err)
				}
				startProxyExpectingError(t, ev, engine, port, nil)
				_ = held.Close()
				upstream := startVlessServer(t)
				link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Again", testUUID, upstream)
				startEngineInProxyModeOn(t, engine, link, port)
				ev.waitFor(t, core.EngineConnected, 30*time.Second)
			})
		})
	}
}

// With a login the port carries TCP alone. mihomo names it to a client that asks
// for UDP all the same, so its session needs the UDP port to itself; xray refuses
// the request, and a UDP socket on the port is no conflict.
func TestSmoke_ProxyPortWithLoginAndUDPHolder(t *testing.T) {
	core.Initialize()
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			ev := captureEvents(t)
			port := freePort(t)
			held, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			if engine == "mihomo" {
				got := startProxyExpectingError(t, ev, engine, port, map[string]string{
					"proxyUser": proxyTestUser, "proxyPass": proxyTestPass,
				})
				if want := "[mihomo] Port in use: 127.0.0.1:" + strconv.Itoa(port); got != want {
					t.Fatalf("reason %q, want %q", got, want)
				}
				assertNothingRuns(t)
				return
			}
			upstream := startVlessServer(t)
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Login", testUUID, upstream)
			startEngineInProxyModeOn(t, engine, link, port,
				"proxyUser", proxyTestUser, "proxyPass", proxyTestPass)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
		})
	}
}

func startEngineInProxyModeOn(t *testing.T, engine, link string, port int, extra ...string) {
	t.Helper()
	opts := map[string]string{
		"proxyPort":         strconv.Itoa(port),
		"geoAssetsDir":      smokeAssetDir,
		"resolveExternalIp": "0",
	}
	for i := 0; i+1 < len(extra); i += 2 {
		opts[extra[i]] = extra[i+1]
	}
	if res := core.EngineStart(engine, core.EngineStartRequest{Config: link, DNS: "1.1.1.1", LogLevel: 3, Opts: opts}); res != core.ResultSuccess {
		t.Fatalf("EngineStart %s = %d", engine, res)
	}
	t.Cleanup(func() { stopEngine(t, engine) })
}

// socksFetch asks a SOCKS5 proxy, with a login when user is set, for the echo
// server's body.
func socksFetch(port int, user, pass, host string, dstPort int) (string, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	method := byte(0)
	if user != "" {
		method = 2
	}
	if _, err := c.Write([]byte{5, 1, method}); err != nil {
		return "", err
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(c, greeting); err != nil {
		return "", err
	}
	if greeting[1] != method {
		return "", fmt.Errorf("method %d refused, server chose %d", method, greeting[1])
	}
	if method == 2 {
		req := append([]byte{1, byte(len(user))}, user...)
		req = append(req, byte(len(pass)))
		req = append(req, pass...)
		if _, err := c.Write(req); err != nil {
			return "", err
		}
		status := make([]byte, 2)
		if _, err := io.ReadFull(c, status); err != nil {
			return "", err
		}
		if status[1] != 0 {
			return "", fmt.Errorf("login refused, status %d", status[1])
		}
	}
	ip := net.ParseIP(host).To4()
	req := append([]byte{5, 1, 0, 1}, ip...)
	req = append(req, byte(dstPort>>8), byte(dstPort))
	if _, err := c.Write(req); err != nil {
		return "", err
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		return "", err
	}
	if reply[1] != 0 {
		return "", fmt.Errorf("connect refused, reply %d", reply[1])
	}
	if _, err := c.Write([]byte("GET / HTTP/1.0\r\nHost: " + host + "\r\n\r\n")); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(c)
	if err != nil && len(raw) == 0 {
		return "", err
	}
	return string(raw), nil
}

// httpFetch asks an HTTP proxy for target; a proxy's own refusal is a status.
func httpFetch(port int, user, pass, target string) (int, string, error) {
	proxy := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	if user != "" {
		proxy.User = url.UserPassword(user, pass)
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
	}
	resp, err := client.Get(target)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

// One port serves SOCKS5 and HTTP, open or behind a login, on both engines.
func TestSmoke_ProxyPortServesSocksAndHTTP(t *testing.T) {
	core.Initialize()
	echo := echoBody(t, "proxy-port-body-198.51.100.61")
	echoURL, _ := url.Parse(echo.URL)
	echoPort, _ := strconv.Atoi(echoURL.Port())

	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			t.Run("open", func(t *testing.T) {
				ev := captureEvents(t)
				upstream := startVlessServer(t)
				link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Open", testUUID, upstream)
				port := freePort(t)
				startEngineInProxyModeOn(t, engine, link, port)
				ev.waitFor(t, core.EngineConnected, 30*time.Second)

				body, err := socksFetch(port, "", "", "127.0.0.1", echoPort)
				if err != nil || !strings.Contains(body, "proxy-port-body") {
					t.Fatalf("SOCKS5 through the port: %q, %v", body, err)
				}
				status, body, err := httpFetch(port, "", "", echo.URL)
				if err != nil || status != 200 || !strings.Contains(body, "proxy-port-body") {
					t.Fatalf("HTTP through the port: %d %q, %v", status, body, err)
				}
			})

			t.Run("login", func(t *testing.T) {
				ev := captureEvents(t)
				upstream := startVlessServer(t)
				link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Login", testUUID, upstream)
				port := freePort(t)
				startEngineInProxyModeOn(t, engine, link, port,
					"proxyUser", proxyTestUser, "proxyPass", proxyTestPass)
				ev.waitFor(t, core.EngineConnected, 30*time.Second)

				body, err := socksFetch(port, proxyTestUser, proxyTestPass, "127.0.0.1", echoPort)
				if err != nil || !strings.Contains(body, "proxy-port-body") {
					t.Fatalf("SOCKS5 with the login: %q, %v", body, err)
				}
				status, body, err := httpFetch(port, proxyTestUser, proxyTestPass, echo.URL)
				if err != nil || status != 200 || !strings.Contains(body, "proxy-port-body") {
					t.Fatalf("HTTP with the login: %d %q, %v", status, body, err)
				}

				if _, err := socksFetch(port, "", "", "127.0.0.1", echoPort); err == nil {
					t.Fatal("SOCKS5 with no login was served")
				}
				if _, err := socksFetch(port, proxyTestUser, "wrong-"+proxyTestPass, "127.0.0.1", echoPort); err == nil {
					t.Fatal("SOCKS5 with a wrong password was served")
				}
				if _, err := socksFetch(port, "wrong-"+proxyTestUser, proxyTestPass, "127.0.0.1", echoPort); err == nil {
					t.Fatal("SOCKS5 with a wrong login was served")
				}
				for name, creds := range map[string][2]string{
					"none":           {"", ""},
					"wrong password": {proxyTestUser, "wrong-" + proxyTestPass},
					"wrong login":    {"wrong-" + proxyTestUser, proxyTestPass},
				} {
					status, body, err := httpFetch(port, creds[0], creds[1], echo.URL)
					if err == nil && (status == 200 || strings.Contains(body, "proxy-port-body")) {
						t.Fatalf("HTTP with %s was served: %d %q", name, status, body)
					}
				}
			})
		})
	}
}

// A process: rule reads the client behind the proxy's connection: this test
// binary is the client, and a rule naming it blocks what a rule naming
// another program does not.
func TestSmoke_ProxyPortAppliesProcessRules(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("process: rules read the client's process on Windows")
	}
	core.Initialize()
	echo := echoBody(t, "process-rule-body-198.51.100.62")
	echoURL, _ := url.Parse(echo.URL)
	echoPort, _ := strconv.Atoi(echoURL.Port())
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfName := filepath.Base(self)

	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			for _, c := range []struct {
				name    string
				process string
				served  bool
			}{
				{"another program", "unrelated-program.exe", true},
				{"this program", selfName, false},
			} {
				t.Run(c.name, func(t *testing.T) {
					ev := captureEvents(t)
					upstream := startVlessServer(t)
					link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Process", testUUID, upstream)
					port := freePort(t)
					startEngineInProxyModeOn(t, engine, link, port,
						"routingTiers", `[{"block":["process:`+c.process+`"]}]`)
					ev.waitFor(t, core.EngineConnected, 30*time.Second)
					body, err := socksFetch(port, "", "", "127.0.0.1", echoPort)
					served := err == nil && strings.Contains(body, "process-rule-body")
					if served != c.served {
						t.Fatalf("a block rule on %s: served=%v (%q, %v), want %v", c.process, served, body, err, c.served)
					}
					stopEngine(t, engine)
				})
			}
		})
	}
}
