//go:build integration

package smoke

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// The session's login and password reach no log line, status text or stats
// error, at Debug, whoever knocks and whatever they send.
func TestSmoke_ProxyLoginNeverLeavesInEvents(t *testing.T) {
	core.Initialize()
	ev := captureEvents(t)
	core.ApplyStatusVerbosity(2)
	t.Cleanup(func() { core.ApplyStatusVerbosity(-1) })
	echo := echoBody(t, "login-secret-body-198.51.100.63")
	echoURL, _ := url.Parse(echo.URL)
	echoPort, _ := strconv.Atoi(echoURL.Port())

	for _, engine := range smokeEngines {
		seen := len(ev.all(core.EngineConnected))
		upstream := startVlessServer(t)
		link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Secret", testUUID, upstream)
		port := freePort(t)
		startEngineInProxyModeOn(t, engine, link, port,
			"proxyUser", proxyTestUser, "proxyPass", proxyTestPass, "probeUrl", echo.URL)
		if !ev.waitForNew(t, core.EngineConnected, seen, 30*time.Second) {
			t.Fatalf("%s did not reach Connected", engine)
		}

		_, err := socksFetch(port, proxyTestUser, proxyTestPass, "127.0.0.1", echoPort)
		t.Logf("%s: SOCKS5 with the login: %v", engine, err)
		_, err = socksFetch(port, proxyTestUser, "wrong-"+proxyTestPass, "127.0.0.1", echoPort)
		t.Logf("%s: SOCKS5 with a wrong password: %v", engine, err)
		_, err = socksFetch(port, "wrong-"+proxyTestUser, proxyTestPass, "127.0.0.1", echoPort)
		t.Logf("%s: SOCKS5 with a wrong login: %v", engine, err)
		status, _, err := httpFetch(port, proxyTestUser, proxyTestPass, echo.URL)
		t.Logf("%s: HTTP with the login: %d %v", engine, status, err)
		status, _, err = httpFetch(port, proxyTestUser, "wrong-"+proxyTestPass, echo.URL)
		t.Logf("%s: HTTP with a wrong password: %d %v", engine, status, err)
		status, _, err = httpFetch(port, "wrong-"+proxyTestUser, proxyTestPass, echo.URL)
		t.Logf("%s: HTTP with a wrong login: %d %v", engine, status, err)
		time.Sleep(500 * time.Millisecond)
		stopEngine(t, engine)
	}

	basic := base64.StdEncoding.EncodeToString([]byte(proxyTestUser + ":" + proxyTestPass))
	secrets := []string{proxyTestUser, proxyTestPass, basic}
	events := ev.everything()
	logLines := 0
	for code, msgs := range events {
		for _, msg := range msgs {
			if code == core.LogEvent || code == core.LogError {
				logLines++
			}
			for _, secret := range secrets {
				if strings.Contains(msg, secret) {
					t.Errorf("event %d carries %q: %s", code, secret, msg)
				}
			}
		}
	}
	if logLines == 0 {
		t.Fatal("the run logged nothing, so it checks nothing")
	}
}

func TestSmoke_ProxyLoginIsRemovedWhateverStartsAfterIt(t *testing.T) {
	core.Initialize()
	core.ApplyStatusVerbosity(2)
	t.Cleanup(func() { core.ApplyStatusVerbosity(-1) })
	echo := echoBody(t, "proxy-login")
	const user, pass = "review/old-user", "old@pass1"
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			ev := captureEvents(t)
			upstream := startVlessServer(t)
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Login", testUUID, upstream)
			port := freePort(t)
			startEngineInProxyModeOn(t, engine, link, port, "proxyUser", user, "proxyPass", pass)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
			basic := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
			for _, value := range []string{user, pass, "review%2Fold-user", "old%40pass1", basic, strings.TrimRight(basic, "=")} {
				if got := logfmt.Scrub(value); got != "[redacted]" {
					t.Errorf("Scrub(%q) = %q", value, got)
				}
			}

			req := core.EngineStartRequest{Config: link, Opts: map[string]string{
				"proxyPort": strconv.Itoa(freePort(t)), "proxyUser": "new-user", "proxyPass": "new-pass",
				"resolveExternalIp": "0", "geoAssetsDir": smokeAssetDir,
			}}
			if res := core.EngineStart(engine, req); res != core.ResultSuccess {
				t.Fatalf("duplicate start returned %d", res)
			}
			ev.waitFor(t, core.EngineAlreadyRunning, 10*time.Second)
			for _, other := range smokeEngines {
				if other != engine {
					if res := core.EngineStart(other, req); res != core.ResultError {
						t.Fatalf("conflicting start returned %d", res)
					}
					ev.waitFor(t, core.EngineConflictOtherCore, 10*time.Second)
				}
			}
			if got := logfmt.Scrub(user + " " + pass + " new-user new-pass"); got != "[redacted] [redacted] new-user new-pass" {
				t.Errorf("redaction after refused and duplicate starts = %q", got)
			}
			if status, _, err := httpFetch(port, user, pass, echo.URL); err != nil || status != 200 {
				t.Fatalf("HTTP through the original listener: %d, %v", status, err)
			}
			stopEngine(t, engine)
			ev.waitFor(t, core.EngineDisconnected, 10*time.Second)
			for _, line := range ev.all(core.LogEvent) {
				if strings.Contains(line, user) || strings.Contains(line, pass) {
					t.Errorf("log contains proxy credentials: %s", line)
				}
			}
			if got := logfmt.Scrub(user + " " + pass); got != "[redacted] [redacted]" {
				t.Errorf("redaction after stop = %q", got)
			}
		})
	}
}

// startProxySession starts a proxy session and waits for it to read Connected.
func startProxySession(t *testing.T, ev *eventLog, engine, link string, port int, extra ...string) {
	t.Helper()
	opts := map[string]string{"proxyPort": strconv.Itoa(port), "geoAssetsDir": smokeAssetDir, "resolveExternalIp": "0"}
	for i := 0; i+1 < len(extra); i += 2 {
		opts[extra[i]] = extra[i+1]
	}
	seen := len(ev.all(core.EngineConnected))
	if res := core.EngineStart(engine, core.EngineStartRequest{Config: link, DNS: "1.1.1.1", LogLevel: 3, Opts: opts}); res != core.ResultSuccess {
		t.Fatalf("EngineStart %s = %d", engine, res)
	}
	t.Cleanup(func() { stopEngine(t, engine) })
	if !ev.waitForNew(t, core.EngineConnected, seen, 30*time.Second) {
		t.Fatalf("%s did not reach Connected", engine)
	}
}

// stopProxySession stops the session and waits for the Disconnected the app
// frees the port on.
func stopProxySession(t *testing.T, ev *eventLog, engine string) {
	t.Helper()
	seen := len(ev.all(core.EngineDisconnected))
	core.EngineStop(engine)
	if !ev.waitForNew(t, core.EngineDisconnected, seen, 10*time.Second) {
		t.Fatalf("%s did not reach Disconnected", engine)
	}
}

// Clients that keep asking while the session stops write no login in the
// session's last lines, at Debug.
func TestSmoke_ProxyClientsOfAStoppingSessionLeakNoLogin(t *testing.T) {
	core.Initialize()
	core.ApplyStatusVerbosity(2)
	t.Cleanup(func() { core.ApplyStatusVerbosity(-1) })
	echo := echoBody(t, "stopping")
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			ev := captureEvents(t)
			user, pass := "stop-user-"+engine, "stop-pass-"+engine
			link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Stopping", testUUID, startVlessServer(t))
			for round := 0; round < 8; round++ {
				port := freePort(t)
				startProxySession(t, ev, engine, link, port, "proxyUser", user, "proxyPass", pass)
				quit := make(chan struct{})
				var clients sync.WaitGroup
				for i := 0; i < 12; i++ {
					clients.Add(1)
					go func() {
						defer clients.Done()
						for {
							select {
							case <-quit:
								return
							default:
								_, _, _ = httpFetch(port, user, pass, echo.URL)
							}
						}
					}()
				}
				time.Sleep(150 * time.Millisecond)
				stopProxySession(t, ev, engine)
				time.Sleep(50 * time.Millisecond)
				close(quit)
				clients.Wait()
				for code, messages := range ev.everything() {
					for _, message := range messages {
						if strings.Contains(message, user) || strings.Contains(message, pass) {
							t.Fatalf("round %d: event %d carries the login: %s", round, code, message)
						}
					}
				}
				ev.reset()
			}
		})
	}
}
