//go:build integration

package smoke

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

// Each connection through the proxy is recorded once, however soon it closes
// or long it stays, a UDP socket's among them, and only while the inspector is
// on: with the inbound and the outcome, and on mihomo the rule.
func TestSmoke_InspectorRecordsEachConnectionOfAProxySessionOnce(t *testing.T) {
	core.Initialize()
	upstream := startVlessServer(t)
	echo := echoBody(t, "198.51.100.50")
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#My%%20server", testUUID, upstream)
	echoURL, _ := url.Parse(echo.URL)
	silent := silentServer(t)
	datagrams := udpEchoServer(t)

	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			ev := captureEvents(t)
			t.Cleanup(func() { core.ApplyConnInspector(false) })
			proxyPort := startEngineInProxyMode(t, engine, link, map[string]string{
				"probeUrl":          echo.URL,
				"resolveExternalIp": "0",
				"disableIPv6":       "1",
			}, nil)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)

			fetch := func(times int) {
				t.Helper()
				for range times {
					if status, _, err := httpFetch(proxyPort, "", "", echo.URL); err != nil || status != 200 {
						t.Fatalf("fetch through the proxy: %d, %v", status, err)
					}
				}
			}
			// recorded are the connections to port, past two of the inspector's
			// polls, so that a second report would be in. The test's own server
			// is an xray too, and its connections name no inbound.
			recorded := func(port int) (records []connRecord) {
				time.Sleep(1600 * time.Millisecond)
				for _, record := range ev.connections(t) {
					if record.Engine == engine && record.Inbound != "" && record.Host == "127.0.0.1" && record.Port == strconv.Itoa(port) {
						records = append(records, record)
					}
				}
				return records
			}
			echoPort, _ := strconv.Atoi(echoURL.Port())

			fetch(2)
			core.ApplyConnInspector(true)
			fetch(5)
			short := recorded(echoPort)
			if len(short) != 5 {
				t.Fatalf("5 fetches recorded as %d connections; captured %v", len(short), ev.all(core.ConnEvent))
			}
			for _, record := range short {
				if record.Status != "accepted" || record.Outbound == "" || record.Network != "tcp" {
					t.Errorf("recorded as %+v, want accepted over tcp with its outbound", record)
				}
				if engine == "mihomo" && (record.Outbound != "My server" || record.Rule == "" || record.Inbound != "proxy") {
					t.Errorf("recorded as %+v, want the proxy inbound, My server and the rule", record)
				}
			}

			held, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)))
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			socksConnectTo(t, held, silent)
			if long := recorded(silent); len(long) != 1 {
				t.Errorf("a connection that stays open recorded %d times: %+v", len(long), long)
			}

			if !socksUDPRelays(t, proxyPort, "", "", datagrams) {
				t.Fatal("the proxy relayed no UDP")
			}
			if udp := recorded(datagrams.Port); len(udp) != 1 || udp[0].Network != "udp" {
				t.Errorf("a UDP socket recorded as %+v, want one udp connection", udp)
			}

			pathConnect(t, proxyPort, net.JoinHostPort("127.0.0.1", strconv.Itoa(silent)))
			for _, event := range ev.all(core.ConnEvent) {
				if strings.Contains(event, "secret") {
					t.Errorf("a request's path was recorded: %s", event)
				}
			}
			core.ApplyConnInspector(false)
			fetch(2)
			if after := recorded(echoPort); len(after) != len(short) {
				t.Errorf("%d connections recorded with the inspector off", len(after)-len(short))
			}
			core.ApplyConnInspector(true)
			fetch(1)
			if again := recorded(echoPort); len(again) != len(short)+1 {
				t.Errorf("turned on again, the inspector recorded %d connections, want 1", len(again)-len(short))
			}
		})
	}
}

// A connection whose dial outlives the recording it began in is in neither that
// one nor the next.
func TestSmoke_InspectorLeavesADelayedDialOutOfTheNextRecording(t *testing.T) {
	core.Initialize()
	echo := echoBody(t, "198.51.100.51")
	for _, engine := range smokeEngines {
		t.Run(engine, func(t *testing.T) {
			ev := captureEvents(t)
			t.Cleanup(func() { core.ApplyConnInspector(false) })
			slow := silentServer(t)
			upstream, asked, answer := delayingSocksServer(t, slow)
			proxyPort := startEngineInProxyMode(t, engine, fmt.Sprintf("socks5://127.0.0.1:%d#slow", upstream), map[string]string{
				"probeUrl":          echo.URL,
				"resolveExternalIp": "0",
				"disableIPv6":       "1",
			}, nil)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)

			core.ApplyConnInspector(true)
			go func() { _, _ = socksConnect(proxyPort, "127.0.0.1", uint16(slow)) }()
			select {
			case <-asked:
			case <-time.After(10 * time.Second):
				t.Fatal("the server was not asked for the slow connection")
			}
			core.ApplyConnInspector(false)
			before := len(ev.connections(t))
			core.ApplyConnInspector(true)
			close(answer)
			if status, _, err := httpFetch(proxyPort, "", "", echo.URL); err != nil || status != 200 {
				t.Fatalf("fetch through the proxy: %d, %v", status, err)
			}
			time.Sleep(1600 * time.Millisecond)
			fetched := false
			for _, record := range ev.connections(t)[before:] {
				if record.Port == strconv.Itoa(slow) {
					t.Errorf("the next recording holds %+v", record)
				}
				fetched = fetched || record.Engine == engine && record.Port == echo.Listener.Addr().String()[len("127.0.0.1:"):]
			}
			if !fetched {
				t.Error("the next recording holds no connection of its own")
			}
		})
	}
}

// delayingSocksServer relays every connection but those to slow, which it
// answers once answer is closed. asked says that one came.
func delayingSocksServer(t *testing.T, slow int) (port int, asked <-chan struct{}, answer chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	came, answer := make(chan struct{}, 16), make(chan struct{})
	serve := func(c net.Conn) {
		defer c.Close()
		b := make([]byte, 262)
		if _, err := io.ReadFull(c, b[:2]); err != nil {
			return
		}
		_, _ = io.ReadFull(c, b[:b[1]])
		_, _ = c.Write([]byte{5, 0})
		// Every address the test reaches is an IPv4 one.
		if _, err := io.ReadFull(c, b[:10]); err != nil || b[3] != 1 {
			return
		}
		to := int(b[8])<<8 | int(b[9])
		if to == slow {
			came <- struct{}{}
			<-answer
		}
		target, err := net.Dial("tcp", net.JoinHostPort(net.IP(b[4:8]).String(), strconv.Itoa(to)))
		if err != nil {
			return
		}
		defer target.Close()
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() { _, _ = io.Copy(target, c) }()
		_, _ = io.Copy(c, target)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, came, answer
}

// pathConnect asks the proxy for a CONNECT whose target is a path.
func pathConnect(t *testing.T, proxyPort int, host string) {
	t.Helper()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintf(c, "CONNECT /private?token=secret HTTP/1.1\r\nHost: %s\r\n\r\n", host)
	_, _ = c.Read(make([]byte, 1))
	time.Sleep(200 * time.Millisecond)
}

// silentServer accepts connections and never answers.
func silentServer(t *testing.T) (port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}
