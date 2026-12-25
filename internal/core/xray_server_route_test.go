//go:build !no_xray

package core

import (
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	xrayNet "github.com/xtls/xray-core/common/net"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// A server an outbound dials by name: the system's resolver keeps what it knows,
// and only what it does not know is dialed at the second resolver's address.
func TestXrayServerRoute_ANameTheSystemsResolverMayNotKnow(t *testing.T) {
	needsTheWayOut(t)
	systemResolverCutOff(t, false)
	for _, test := range []struct {
		name, link string
		says       map[string]string
		dialed     string
		asked      []string
	}{
		{"it knows", "ss://chacha20-ietf-poly1305:pw@server.test:8388", map[string]string{device: truth}, "server.test", []string{device}},
		{"it does not", "ss://chacha20-ietf-poly1305:pw@server.test:8388", map[string]string{device: denies, cloudflare: truth}, truth, []string{device, device, cloudflare}},
		{"an HTTPS proxy", "https://user:pw@server.test:8443", map[string]string{device: denies, cloudflare: truth}, truth, []string{device, device, cloudflare}},
		{"an HTTP proxy in the clear", "http://user:pw@server.test:8080", map[string]string{device: denies}, "", []string{device, device}},
		{"SOCKS", "socks5://user:pw@server.test:1080", map[string]string{device: denies}, "", []string{device, device}},
	} {
		t.Run(test.name, func(t *testing.T) {
			network := (&aNetwork{says: test.says}).use(t)
			session := &engineSession{links: []string{test.link}}
			if _, err := session.buildXray(); err != nil {
				t.Fatal(err)
			}
			dialed, _, err := session.xrayServerRoute(t.Context(), xrayNet.TCPDestination(xrayNet.DomainAddress("server.test"), 443))
			if test.dialed == "" {
				if err == nil {
					t.Errorf("dialed %s", dialed)
				}
			} else if err != nil || dialed.Address.String() != test.dialed {
				t.Errorf("dialed %s, %v, want %s", dialed, err, test.dialed)
			}
			// The start's answer serves the dial.
			if asked := network.take(); !slices.Equal(asked, test.asked) {
				t.Errorf("asked %q, want %q", asked, test.asked)
			}
		})
	}
}

func TestXrayStart_ANameTheNetworkDenies(t *testing.T) {
	systemResolverCutOff(t, false)
	network := (&aNetwork{says: map[string]string{device: denies, cloudflare: truth}}).use(t)
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	session := &engineSession{links: []string{"trojan://pw@server.test:443"}, opts: engineOpts{routing: routing.Profile{}}}
	built, err := session.buildXray()
	if err != nil {
		t.Fatal(err)
	}
	if config, _ := json.Marshal(built.Config); !strings.Contains(string(config), truth) {
		t.Errorf("the server is not dialed at its address: %s", config)
	}
	network.take()
	session = &engineSession{links: []string{"vless://" + id + "@server.test:80?security=none"}}
	_, _ = session.buildXray()
	if asked := network.take(); !slices.Equal(asked, []string{device, device}) {
		t.Errorf("for a server in the clear %q were asked", asked)
	}
}

// A stop does not wait for the names of the session it ends to be found.
func TestXrayStart_AStopEndsItsLookups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		systemResolverCutOff(t, false)
		network := (&aNetwork{says: map[string]string{device: silent, cloudflare: silent, google: silent}}).use(t)
		x := &CoreController{}
		links := []string{"trojan://pw@one.test:443", "trojan://pw@two.test:443", "trojan://pw@three.test:443"}
		session := &engineSession{x: x, links: links}
		built := make(chan struct{})
		go func() {
			_, _ = session.buildXray()
			close(built)
		}()
		time.Sleep(time.Second)
		synctest.Wait()
		network.take()
		start := time.Now()
		x.endCurrentSession()
		<-built
		if asked := network.take(); len(asked) != 0 || time.Since(start) != 0 {
			t.Errorf("after the stop %q were asked in %v", asked, time.Since(start))
		}
		// One the stop came before asks nobody.
		session = &engineSession{x: x, links: links, mark: x.sessionGen.Load() - 1}
		if session.mark == 0 {
			session.mark = -1
		}
		_, _ = session.buildXray()
		if asked := network.take(); len(asked) != 0 {
			t.Errorf("a start already ended asked %q", asked)
		}
	})
}

func TestLookupVerdict_KeepsTheSystemsReason(t *testing.T) {
	err := lookupVerdict(&net.DNSError{Err: "no such host", Name: "secret.test", IsNotFound: true})
	if !errors.Is(err, errNameRefused) || strings.Contains(lookupFailureReason(err), "secret") {
		t.Fatalf("%v", err)
	}
}
