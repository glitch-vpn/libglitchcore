//go:build integration && !no_mihomo && !no_xray

package smoke

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const (
	wireGuardPage = "http://" + awgServerAddr + "/"
	silentPage    = wireGuardPage + "silent"
)

// wireGuardServer is a server on loopback with a page only its tunnel opens. A
// request for silentPage is told to asked and gets no answer. link writes the
// client's end under a name.
func wireGuardServer(t *testing.T, engine string, amnezia bool) (link func(name string) string, asked <-chan struct{}) {
	t.Helper()
	uapi := ""
	if amnezia {
		uapi = awg3SharedUAPI
	}
	tnet, public, private, port := startWireGuardNet(t, uapi, awgServerAddr)
	listener, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(awgServerAddr), Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	arrived := make(chan struct{}, 16)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/silent" {
			arrived <- struct{}{}
			<-r.Context().Done()
		}
		_, _ = w.Write([]byte("page"))
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return func(name string) string {
		if engine == "xray" {
			document, err := documentlink.Encode(documentlink.Xray, name, []byte(fmt.Sprintf(
				`[{"protocol":"wireguard","settings":{"address":["10.66.0.2/32"],"secretKey":%q,"peers":[{"publicKey":%q,"endpoint":"127.0.0.1:%d"}]}}]`,
				private.base64(), public.base64(), port)))
			if err != nil {
				t.Fatal(err)
			}
			return document
		}
		if !amnezia {
			return fmt.Sprintf("wireguard://%s@127.0.0.1:%d?publickey=%s&address=10.66.0.2/32#%s",
				url.QueryEscape(private.base64()), port, url.QueryEscape(public.base64()), name)
		}
		return fmt.Sprintf("# %s\n[Interface]\nPrivateKey = %s\nAddress = 10.66.0.2/32\nJc = 3\nJmin = 40\nJmax = 70\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:%d\n",
			name, private.base64(), awg3SharedINI, public.base64(), port)
	}, arrived
}

// pagesLost opens the page once a second, six times, through the session. The
// first one opens the tunnel too, which takes AmneziaWG a second; a greeting the
// server ignored would take five.
func pagesLost(t *testing.T, proxyPort int, beside func()) (lost int) {
	t.Helper()
	browser := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", proxyPort)}),
	}}
	second := time.NewTicker(time.Second)
	defer second.Stop()
	for i := range 6 {
		if i == 1 {
			browser.Timeout = 900 * time.Millisecond
			if beside != nil {
				beside()
			}
		}
		page, err := browser.Get(wireGuardPage)
		if err != nil {
			lost++
		} else {
			_ = page.Body.Close()
		}
		<-second.C
	}
	return lost
}

type newWireGuardServer = func() (link func(name string) string, asked <-chan struct{})

func onEachWireGuard(t *testing.T, run func(t *testing.T, engine string, amnezia bool, server newWireGuardServer)) {
	core.Initialize()
	for name, c := range map[string]struct {
		engine  string
		amnezia bool
	}{
		"mihomo AmneziaWG 3": {"mihomo", true},
		"mihomo WireGuard":   {"mihomo", false},
		"xray WireGuard":     {"xray", false},
	} {
		t.Run(name, func(t *testing.T) {
			run(t, c.engine, c.amnezia, func() (func(string) string, <-chan struct{}) { return wireGuardServer(t, c.engine, c.amnezia) })
		})
	}
}

// A server answers whoever greeted it last with a pair of keys.
func TestSmoke_APingLeavesTheSessionItsServer(t *testing.T) {
	onEachWireGuard(t, func(t *testing.T, engine string, amnezia bool, server newWireGuardServer) {
		used, _ := server()
		free, _ := server()
		ev := captureEvents(t)
		port := startEngineInProxyMode(t, engine, used("used"), map[string]string{"probeUrl": wireGuardPage, "disableIPv6": "1"}, nil)
		ev.waitFor(t, core.EngineConnected, 30*time.Second)

		var results []pinger.Result
		lost := pagesLost(t, port, func() {
			results = core.MeasurePings(pinger.Request{Links: []string{used("used"), used("renamed"), free("free")}, ProbeURL: wireGuardPage, TimeoutMs: 5000})
		})
		if lost != 0 {
			t.Errorf("%d pages of 6 were lost beside a ping", lost)
		}
		if len(results) != 3 || !results[0].Alive || results[0].Engine != engine || !results[2].Alive {
			t.Errorf("the session's server and a free one: %+v", results)
		} else if results[1].Error != pinger.ErrNotMeasured.Error() {
			t.Errorf("the session's keys in another link: %+v", results[1])
		}
		other := map[string]string{"xray": "mihomo", "mihomo": "xray"}[engine]
		pinned := core.MeasurePings(pinger.Request{Engine: other, Links: []string{used("used")}, ProbeURL: wireGuardPage, TimeoutMs: 5000})
		if len(pinned) != 1 || !pinned[0].Alive || pinned[0].Engine != engine {
			t.Errorf("the session's server with %s asked for: %+v", other, pinned)
		}
	})
}

func TestSmoke_APingOfAPoolLeavesItsServers(t *testing.T) {
	onEachWireGuard(t, func(t *testing.T, engine string, amnezia bool, server newWireGuardServer) {
		if amnezia {
			t.Skip("a config with [Interface] runs alone")
		}
		first, firstAsked := server()
		second, secondAsked := server()
		pool := []string{first("first"), second("second")}
		ev := captureEvents(t)
		port := startEngineInProxyMode(t, engine, strings.Join(pool, "\n"), map[string]string{"probeUrl": wireGuardPage, "disableIPv6": "1"}, nil)
		ev.waitFor(t, core.EngineConnected, 30*time.Second)
		if lost := pagesLost(t, port, func() {
			for _, result := range core.MeasurePings(pinger.Request{Links: pool, ProbeURL: wireGuardPage, TimeoutMs: 5000}) {
				if !result.Alive {
					t.Errorf("%+v", result)
				}
			}
		}); lost != 0 {
			t.Errorf("%d pages of 6 were lost beside a ping", lost)
		}
		for i, asked := range []<-chan struct{}{firstAsked, secondAsked} {
			core.MeasurePings(pinger.Request{Links: pool[i : i+1], ProbeURL: silentPage, TimeoutMs: 500})
			if len(asked) == 0 || len(firstAsked)+len(secondAsked) != len(asked) {
				t.Errorf("the ping of server %d asked them %d and %d times", i+1, len(firstAsked), len(secondAsked))
			}
			for len(asked) > 0 {
				<-asked
			}
		}
	})
}

// Each server of the pool has resolvers of its own behind it: one at an address
// nobody else has, and the default one.
func TestSmoke_APingFindsItsPageThroughTheServerItMeasures(t *testing.T) {
	core.Initialize()
	const resolver = "203.0.113.53"
	var pool []string
	var asked [2]atomic.Int32
	for i := range asked {
		tnet, public, private, port := startWireGuardNet(t, "", awgServerAddr, resolver, dnsconfig.DefaultResolver)
		listener, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(awgServerAddr), Port: 80})
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(func() { _ = server.Close() })
		for _, address := range []string{resolver, dnsconfig.DefaultResolver} {
			names, err := tnet.ListenUDP(&net.UDPAddr{IP: net.ParseIP(address), Port: 53})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = names.Close() })
			go func() {
				query := make([]byte, 512)
				for {
					n, from, err := names.ReadFrom(query)
					if err != nil {
						return
					}
					if _, end, ok := parseQuestion(query[:n]); ok {
						asked[i].Add(1)
						_, _ = names.WriteTo(answerA(query[:end], net.ParseIP(awgServerAddr).To4()), from)
					}
				}
			}()
		}
		pool = append(pool, xrayDocument(t, wireGuardDocument(private, public, "127.0.0.1", port)))
	}
	for name, dns := range map[string]dnsconfig.Config{
		"named by hosts":    {Servers: []string{"names.test:53"}, Hosts: map[string][]string{"names.test": {resolver}}},
		"fake-ip":           {Mode: dnsconfig.ModeFakeIP, Servers: []string{resolver}},
		"plain":             {Servers: []string{resolver}},
		"only DoT":          {Servers: []string{"tls://" + resolver}},
		"only the system's": {Servers: []string{"localhost"}},
	} {
		t.Run(name, func(t *testing.T) {
			ev := captureEvents(t)
			port := startEngineInProxyMode(t, "xray", strings.Join(pool, "\n"), map[string]string{
				"probeUrl": wireGuardPage, "disableIPv6": "1", "resolveExternalIp": "0",
				"routingTiers": `[{"direct":["domain:direct.test"]}]`, // so that there is a way past the tunnel
			}, &dns)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
			if !dns.FakeIP() {
				browser := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
					DisableKeepAlives: true, Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", port)}),
				}}
				page, err := browser.Get("http://session.test/")
				if err != nil {
					t.Fatalf("the session itself opens no page: %v", err)
				}
				_ = page.Body.Close()
			}
			for i, link := range pool {
				asked[0].Store(0)
				asked[1].Store(0)
				results := core.MeasurePings(pinger.Request{Links: []string{link}, ProbeURL: fmt.Sprintf("http://page%d.test/", i), TimeoutMs: 3000})
				if len(results) != 1 || !results[0].Alive || asked[i].Load() == 0 || asked[1-i].Load() != 0 {
					t.Errorf("server %d: %+v, the resolvers were asked %d and %d times", i, results, asked[0].Load(), asked[1].Load())
				}
			}
		})
	}
}

// A resolver over HTTPS keeps its connection for minutes.
func TestSmoke_PingsLeaveNoConnectionToAResolver(t *testing.T) {
	core.Initialize()
	const resolver = "203.0.113.53"
	tnet, public, private, port := startWireGuardNet(t, "", awgServerAddr, resolver)
	page, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(awgServerAddr), Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	names, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(resolver), Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	pages := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	go func() { _ = pages.Serve(page) }()
	var open, opened atomic.Int32
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodGet {
			query, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		}
		if _, end, ok := parseQuestion(query); ok {
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(answerA(query[:end], net.ParseIP(awgServerAddr).To4()))
		}
	}))
	_ = doh.Listener.Close()
	doh.Listener = names
	doh.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			open.Add(1)
			opened.Add(1)
		case http.StateClosed:
			open.Add(-1)
		}
	}
	doh.StartTLS()
	t.Cleanup(func() { _ = pages.Close(); doh.Close() })
	link := fmt.Sprintf("wireguard://%s@127.0.0.1:%d?publickey=%s&address=10.66.0.2/32", url.QueryEscape(private.base64()), port, url.QueryEscape(public.base64()))
	ev := captureEvents(t)
	startEngineInProxyMode(t, "mihomo", link, map[string]string{"probeUrl": wireGuardPage, "disableIPv6": "1", "resolveExternalIp": "0"},
		&dnsconfig.Config{Servers: []string{"https://" + resolver + "/dns-query#skip-cert-verify=true"}})
	ev.waitFor(t, core.EngineConnected, 30*time.Second)
	before, already := open.Load(), opened.Load()
	for range 4 {
		if results := core.MeasurePings(pinger.Request{Links: []string{link}, ProbeURL: "http://page.test/", TimeoutMs: 5000}); len(results) != 1 || !results[0].Alive {
			t.Fatalf("%+v", results)
		}
	}
	if opened.Load() == already {
		t.Fatal("the pings never asked the resolver")
	}
	for deadline := time.Now().Add(5 * time.Second); open.Load() > before; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d connections to the resolver are left", open.Load()-before)
		}
	}
}

func TestSmoke_APingUnderWayGivesWayToAConnect(t *testing.T) {
	onEachWireGuard(t, func(t *testing.T, engine string, amnezia bool, server newWireGuardServer) {
		written, asked := server()
		link := written("used")
		ev := captureEvents(t)
		pinged := make(chan []pinger.Result, 1)
		go func() {
			pinged <- core.MeasurePings(pinger.Request{Links: []string{link}, ProbeURL: silentPage, TimeoutMs: 20_000})
		}()
		select {
		case <-asked: // the ping has the tunnel
		case <-time.After(20 * time.Second):
			t.Fatal("the ping never got through")
		}
		port := startEngineInProxyMode(t, engine, link, map[string]string{"probeUrl": wireGuardPage, "disableIPv6": "1"}, nil)
		ev.waitFor(t, core.EngineConnected, 30*time.Second)
		select {
		case results := <-pinged:
			// The Windows run ends whole, and gives nothing for what it was measuring.
			if len(results) == 1 && results[0].Error != pinger.ErrNotMeasured.Error() {
				t.Errorf("the ping that gave way: %+v", results)
			}
		case <-time.After(time.Second):
			t.Error("the ping goes on beside the session")
		}
		if lost := pagesLost(t, port, nil); lost != 0 {
			t.Errorf("%d pages of 6 were lost after a ping under way", lost)
		}
	})
}

func openCoreRelay(t *testing.T, engine, link string) linkrelay.Info {
	t.Helper()
	info, err := core.OpenLinkRelay(linkrelay.Request{Link: link, Engine: engine, IdleSec: 60})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.CloseLinkRelay(info.ID) })
	return info
}

func TestSmoke_ARelayLeavesTheSessionItsServer(t *testing.T) {
	onEachWireGuard(t, func(t *testing.T, engine string, amnezia bool, server newWireGuardServer) {
		used, _ := server()
		free, _ := server()
		ev := captureEvents(t)
		port := startEngineInProxyMode(t, engine, used("used"), map[string]string{"probeUrl": wireGuardPage, "disableIPv6": "1"}, nil)
		ev.waitFor(t, core.EngineConnected, 30*time.Second)
		if lost := pagesLost(t, port, func() {
			for _, link := range []string{used("used"), free("free")} {
				info := openCoreRelay(t, engine, link)
				for range 2 {
					if body, err := fetchThroughRelay(info, wireGuardPage); err != nil || body != "page" || info.Engine != engine {
						t.Errorf("%s brought %q, %v", info.Engine, body, err)
					}
				}
			}
		}); lost != 0 {
			t.Errorf("%d pages of 6 were lost beside a relay", lost)
		}
		if info, err := core.OpenLinkRelay(linkrelay.Request{Link: used("renamed")}); err == nil {
			core.CloseLinkRelay(info.ID)
			t.Error("a relay took the session's keys in another link")
		}
		stopEngine(t, engine)
		info := openCoreRelay(t, engine, used("used"))
		if body, err := fetchThroughRelay(info, wireGuardPage); err != nil || body != "page" {
			t.Errorf("after the session: %q, %v", body, err)
		}
	})
}

func TestSmoke_ARelayGivesWayToAConnect(t *testing.T) {
	onEachWireGuard(t, func(t *testing.T, engine string, amnezia bool, server newWireGuardServer) {
		written, asked := server()
		link := written("used")
		ev := captureEvents(t)
		info := openCoreRelay(t, engine, link)
		ended := make(chan error, 1)
		go func() {
			_, err := fetchThroughRelay(info, silentPage)
			ended <- err
		}()
		select {
		case <-asked: // the relay has the tunnel
		case <-time.After(20 * time.Second):
			t.Fatal("the relay never got through")
		}
		port := startEngineInProxyMode(t, engine, link, map[string]string{"probeUrl": wireGuardPage, "disableIPv6": "1"}, nil)
		ev.waitFor(t, core.EngineConnected, 30*time.Second)
		select {
		case err := <-ended:
			if err == nil {
				t.Error("the download came whole")
			}
		case <-time.After(time.Second):
			t.Error("the relay goes on beside the session")
		}
		if lost := pagesLost(t, port, nil); lost != 0 {
			t.Errorf("%d pages of 6 were lost after a relay", lost)
		}
	})
}
