package core

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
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

// A chain's first hop is dialed by this device and so cannot be its own
// listener. A later hop is dialed by the one before it, on that server.
func TestRefuseOwnListenerAsServer_ReadsWhatThisDeviceDials(t *testing.T) {
	const own, other = "socks5://127.0.0.1:10808#a", "socks5://203.0.113.7:1080#b"
	chain := func(first, second string) routing.Profile {
		return routing.Profile{
			Targets: &routing.Targets{
				Version: routing.TargetsVersion,
				Servers: []routing.TargetServer{{ID: "a", Link: first}, {ID: "b", Link: second}},
				Chains:  []routing.TargetChain{{ID: "c", Hops: []string{"a", "b"}}},
				Groups:  []routing.TargetGroup{{ID: "g", Servers: []string{"b", "a"}}},
			},
		}
	}
	routed := func(p routing.Profile, to string) routing.Profile {
		p.Tiers = []routing.Tier{{Routes: []routing.Route{{To: to, Match: []string{"full:a.example"}}}}}
		return p
	}
	for name, test := range map[string]struct {
		link    string
		port    int
		profile routing.Profile
		refused bool
	}{
		"the session's server":       {link: own, port: 10808, refused: true},
		"localhost in any case":      {link: "socks5://LocalHost:10808#a", port: 10808, refused: true},
		"the unspecified address":    {link: "socks5://0.0.0.0:10808#a", port: 10808, refused: true},
		"an IPv6 loopback":           {link: "socks5://[::1]:10808#a", port: 10808, refused: true},
		"another name":               {link: "socks5://localhost.example:10808#a", port: 10808},
		"another port":               {link: own, port: 10809},
		"no proxy":                   {link: own},
		"another device":             {link: "socks5://203.0.113.7:10808#a", port: 10808},
		"a chain's first hop":        {link: other, port: 10808, profile: routed(chain(own, other), "c"), refused: true},
		"a chain's later hop":        {link: other, port: 10808, profile: routed(chain(other, own), "c")},
		"a group's member":           {link: other, port: 10808, profile: routed(chain(own, other), "g"), refused: true},
		"a target no route leads to": {link: other, port: 10808, profile: chain(own, other)},
	} {
		s := &engineSession{links: []string{test.link}, opts: engineOpts{proxyPort: test.port, routing: test.profile}}
		var taken *portInUseError
		if err := s.refuseOwnListenerAsServer(); errors.As(err, &taken) != test.refused {
			t.Errorf("%s: %v, want refused %v", name, err, test.refused)
		}
	}
}
