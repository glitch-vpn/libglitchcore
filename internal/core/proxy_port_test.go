package core

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

func TestBeginProxySession_RemovesTheLoginInTheFormsAClientWritesIt(t *testing.T) {
	t.Cleanup(logfmt.ForgetSessionSecretsForTest)
	const user, pass = "a b/c", "p@ss:12"
	x := &CoreController{}
	x.beginProxySession(engineOpts{proxyPort: 1080, proxyUser: user, proxyPass: pass})
	if !x.proxySession.Load() {
		t.Fatal("a proxy session was not marked")
	}
	basic := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	if !strings.HasSuffix(basic, "=") {
		t.Fatal("the fixture needs a padded form")
	}
	for _, form := range []string{
		user, pass, url.User(user).String(), url.QueryEscape(pass), basic, strings.TrimRight(basic, "="),
	} {
		if got := logfmt.Scrub("got " + form + " here"); got != "got [redacted] here" {
			t.Errorf("Scrub of %q = %q", form, got)
		}
	}

	x.endProxySession()
	if x.proxySession.Load() {
		t.Error("a session without a proxy kept the mark")
	}
	if got := logfmt.Scrub("got " + user + " here"); got != "got [redacted] here" {
		t.Errorf("the login of an ended session reached the log: %q", got)
	}

	x.beginProxySession(engineOpts{proxyPort: 1081, proxyUser: "next-user", proxyPass: "next-pass"})
	if got := logfmt.Scrub(user + " next-user next-pass"); got != "[redacted] [redacted] [redacted]" {
		t.Errorf("a new session replaced the earlier login: %q", got)
	}
}

func TestRefuseOwnListener_ReadsTheAddressOfTheSocket(t *testing.T) {
	x := new(CoreController)
	x.beginProxySession(engineOpts{proxyPort: 10808})
	t.Cleanup(x.endProxySession)
	for address, want := range map[string]error{
		"127.0.0.1:10808": errOwnProxyListener, "127.9.8.7:10808": errOwnProxyListener,
		"[::1]:10808": errOwnProxyListener, "[::ffff:127.0.0.1]:10808": errOwnProxyListener,
		"0.0.0.0:10808": errOwnProxyListener, "[::]:10808": errOwnProxyListener,
		"127.0.0.1:10809": nil, "192.168.1.1:10808": nil, "[2001:db8::1]:10808": nil,
	} {
		if err := refuseOwnListener("tcp", address, nil); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", address, err, want)
		}
	}
	x.endProxySession()
	if err := refuseOwnListener("tcp", "127.0.0.1:10808", nil); err != nil {
		t.Errorf("the port stayed refused after the session: %v", err)
	}
}
