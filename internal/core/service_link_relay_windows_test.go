//go:build service && windows

package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/proxy"
	"golang.org/x/sys/windows"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

func askForRelay(link string) string {
	request, _ := json.Marshal(linkrelay.Request{Link: link, IdleSec: 3600})
	return `{"action":"link_relay","payload":` + string(request) + `}`
}

// quietServer takes connections and answers nothing.
type quietServer struct {
	link    string
	address string
	taken   chan net.Conn
}

func newQuietServer(t *testing.T) quietServer {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	server := quietServer{address: address, link: "trojan://hunter2@" + address + "?sni=server.test", taken: make(chan net.Conn, 16)}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.taken <- conn
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		for len(server.taken) > 0 {
			(<-server.taken).Close()
		}
	})
	return server
}

func (r *passRig) openRelay(t *testing.T, caller pipeCaller, link string) (*commandPipeClient, linkrelay.Info) {
	t.Helper()
	client := r.connect(t, caller)
	resp := client.send(t, askForRelay(link))
	if !resp.OK {
		t.Fatalf("refused: %s", resp.Error)
	}
	_ = client.conn.SetDeadline(time.Time{})
	raw, _ := json.Marshal(resp.Data)
	var info linkrelay.Info
	if err := json.Unmarshal(raw, &info); err != nil || info.ID == "" || info.Port == 0 {
		t.Fatalf("answered %s, %v", raw, err)
	}
	return client, info
}

// download is a connection through the relay that has asked for something.
func download(t *testing.T, info linkrelay.Info) net.Conn {
	t.Helper()
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", info.Port), &proxy.Auth{User: info.User, Password: info.Password}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", "panel.test:443")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := io.WriteString(conn, "GET /"); err != nil {
		t.Fatal(err)
	}
	return conn
}

func noLinkRelay() bool {
	tunnelPings.mu.Lock()
	defer tunnelPings.mu.Unlock()
	return len(serviceLinkRelays) == 0 && tunnelPings.count == 0
}

func requireRelayGone(t *testing.T, info linkrelay.Info) {
	t.Helper()
	if conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", info.Port), time.Second); err == nil {
		conn.Close()
		t.Error("the relay still listens")
	}
	if !noLinkRelay() {
		t.Error("the relay is still counted")
	}
}

func TestTheServiceCarriesARelaysConnections(t *testing.T) {
	rig, server := newPassRig(t), newQuietServer(t)
	client, info := rig.openRelay(t, pipeCaller{user: rig.user}, server.link)
	for range 2 {
		download(t, info)
		select {
		case conn := <-server.taken:
			defer conn.Close()
		case <-time.After(5 * time.Second):
			t.Fatal("nothing reached the server")
		}
	}
	client.conn.Close()
	client.waitClosed(t)
	requireRelayGone(t, info)
}

func TestTheServiceRefusesARelay(t *testing.T) {
	session := func(state liveness.State) func(*passRig) {
		return func(rig *passRig) {
			s := &engineSession{x: rig.ctl, engine: "xray"}
			s.linkState.Store(int32(state))
			rig.ctl.current.Store(s)
		}
	}
	for name, arrange := range map[string]func(*passRig){
		"with the switch off":      func(*passRig) { trafficBlock.on = false },
		"with the switch not read": func(*passRig) { trafficBlock.known = false },
		"with a switch on trial":   func(*passRig) { trafficBlock.record.Awaiting = true },
		"during a start":           func(rig *passRig) { rig.ctl.starts.begin(engineStart{engine: "xray"}) },
		"with the link up":         session(liveness.StateUp),
		"with the link dead":       session(liveness.StateDown),
		"with the user unreadable": func(rig *passRig) { rig.service.access.trafficHidden = true },
	} {
		t.Run(name, func(t *testing.T) {
			rig, server := newPassRig(t), newQuietServer(t)
			arrange(rig)
			for _, caller := range []pipeCaller{{user: rig.user}, {user: madeUpUserSID(t, "500"), administrator: true}} {
				if resp := rig.connect(t, caller).send(t, askForRelay(server.link)); resp.OK || resp.Error != string(owntraffic.NoEligibleRoute) {
					t.Fatalf("answered %+v", resp)
				}
			}
			if !noLinkRelay() {
				t.Error("a refused relay left something")
			}
		})
	}
	t.Run("to another user", func(t *testing.T) {
		rig := newPassRig(t)
		if resp := rig.connect(t, pipeCaller{user: madeUpUserSID(t, "1002")}).send(t, askForRelay("trojan://pw@127.0.0.1:1")); resp.OK || resp.Error != accessDeniedReply {
			t.Fatalf("answered %+v", resp)
		}
	})
}

// The network would read the host of a download from any of these.
func TestTheServiceOpensNoRelayInTheClear(t *testing.T) {
	const id = "11111111-1111-1111-1111-111111111111"
	for _, link := range []string{"socks5://u:p@127.0.0.1:1080", "http://127.0.0.1:8080", "vless://" + id + "@127.0.0.1:443?type=tcp"} {
		rig := newPassRig(t)
		client := rig.connect(t, pipeCaller{user: rig.user})
		if resp := client.send(t, askForRelay(link)); resp.OK || resp.Error != string(owntraffic.Unsupported) {
			t.Errorf("%s: answered %+v", link, resp)
		}
		client.waitClosed(t)
		if !noLinkRelay() {
			t.Error("a refused relay left something")
		}
	}
}

func TestWhatEndsTheServicesRelay(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *passRig, *commandPipeClient){
		"the client leaves": func(_ *testing.T, _ *passRig, client *commandPipeClient) { client.conn.Close() },
		"the client writes": func(_ *testing.T, _ *passRig, client *commandPipeClient) { _, _ = client.conn.Write([]byte("\n")) },
		"a session starts": func(t *testing.T, rig *passRig, _ *commandPipeClient) {
			_, _, done, err := rig.ctl.beginStart(engineStart{engine: "xray"}, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer done()
			awaitTunnelPings()
			if !noLinkRelay() {
				t.Error("the start did not wait for the relay")
			}
		},
		"the traffic block is set": func(*testing.T, *passRig, *commandPipeClient) {
			dispatchCommand(pipeCommand{Action: "set_traffic_block", Payload: json.RawMessage(`{"request":"{\"on\":true,\"keep\":true,\"trial\":1}"}`)})
		},
		"the traffic block is repaired": func(t *testing.T, _ *passRig, _ *commandPipeClient) {
			previous := openEngineToSync
			openEngineToSync = func() (windows.Handle, error) { return 0, errors.New("no engine in a test") }
			t.Cleanup(func() { openEngineToSync = previous })
			_ = syncTrafficBlock()
		},
		"another user is served": func(t *testing.T, rig *passRig, _ *commandPipeClient) {
			rig.service.access.changeServedUser(madeUpUserSID(t, "1002"), rig.service.onServedUserChange)
		},
		"the user cannot be read": func(_ *testing.T, rig *passRig, _ *commandPipeClient) { rig.service.onActiveUserUnreadable() },
	} {
		t.Run(name, func(t *testing.T) {
			rig, server := newPassRig(t), newQuietServer(t)
			// An administrator's own connection outlives a change of user.
			client, info := rig.openRelay(t, pipeCaller{user: madeUpUserSID(t, "500"), administrator: true}, server.link)
			carried := download(t, info)
			reached := <-server.taken
			defer reached.Close()
			end(t, rig, client)
			client.waitClosed(t)
			requireRelayGone(t, info)
			_ = carried.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := carried.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("the download goes on: %v", err)
			}
		})
	}
}

func TestTheServicesRelayEndsWithTheService(t *testing.T) {
	rig, server := newPassRig(t), newQuietServer(t)
	resp := admitLinkRelay(rig.ctl, json.RawMessage(`{"link":"`+server.link+`"}`))
	if !resp.OK {
		t.Fatal(resp.Error)
	}
	near, far := net.Pipe()
	defer far.Close()
	defer near.Close()
	service, stop := context.WithCancel(context.Background())
	var info linkrelay.Info
	resp.linkRelay.serve(service, near, func(resp pipeResponse) bool {
		info, _ = resp.Data.(linkrelay.Info)
		stop()
		return resp.OK
	})
	if info.Port == 0 {
		t.Fatal("no relay was opened")
	}
	requireRelayGone(t, info)
}

// Closing by itself, it closes the pipe that the client holds for it.
func TestTheServicesRelayEndsIdle(t *testing.T) {
	rig, server := newPassRig(t), newQuietServer(t)
	resp := admitLinkRelay(rig.ctl, json.RawMessage(`{"link":"`+server.link+`","idleSec":3600}`))
	if !resp.OK || resp.linkRelay.req.IdleSec != 60 {
		t.Fatalf("admitted %+v", resp)
	}
	resp.linkRelay.release()
	client := rig.connect(t, pipeCaller{user: rig.user})
	if resp := client.send(t, `{"action":"link_relay","payload":{"link":"`+server.link+`","idleSec":1}}`); !resp.OK {
		t.Fatal(resp.Error)
	}
	client.waitClosed(t)
	if !noLinkRelay() {
		t.Error("the relay is still counted")
	}
}

func TestAFifthRelayIsRefusedAndACommandIsNot(t *testing.T) {
	rig, server := newPassRig(t), newQuietServer(t)
	caller := pipeCaller{user: rig.user}
	first, _ := rig.openRelay(t, caller, server.link)
	for range maxServiceLinkRelays - 1 {
		rig.openRelay(t, caller, server.link)
	}
	if resp := rig.connect(t, caller).send(t, askForRelay(server.link)); resp.OK || resp.Error != tooManyLinkRelaysReply {
		t.Errorf("answered %+v", resp)
	}
	if resp := rig.connect(t, caller).ping(t); !resp.OK {
		t.Errorf("a command is refused beside them: %s", resp.Error)
	}
	first.conn.Close()
	first.waitClosed(t)
	rig.openRelay(t, caller, server.link)
}

// Mihomo looks the name of a server it reaches over UDP up as the link opens.
func TestARelayIsOpenedUnderNoLockAndGivesWayToAStart(t *testing.T) {
	lookup, hosts := lookupServer, hostsFileAddresses
	t.Cleanup(func() { lookupServer, hostsFileAddresses = lookup, hosts })
	hostsFileAddresses = func(context.Context, string, string) ([]net.IP, error) { return nil, errors.New("not there") }
	asking := make(chan struct{})
	lookupServer = func(ctx context.Context, _ string, _ uint16) ([]net.IP, error) {
		close(asking)
		<-ctx.Done()
		return nil, errResolverSilent
	}
	rig := newPassRig(t)
	client := rig.connect(t, pipeCaller{user: rig.user})
	go fmt.Fprintln(client.conn, askForRelay("tuic://11111111-1111-1111-1111-111111111111:pw@server.test:443?sni=a.test"))
	<-asking
	if !trafficBlockMu.TryLock() {
		t.Fatal("the lookup holds the traffic block")
	}
	trafficBlockMu.Unlock()
	if !rig.service.access.mu.TryLock() {
		t.Fatal("the lookup holds off a change of user")
	}
	rig.service.access.mu.Unlock()
	began := time.Now()
	endPings()
	if resp := client.reply(t); resp.OK || resp.Error != string(owntraffic.NoEligibleRoute) {
		t.Errorf("answered %+v", resp)
	}
	awaitTunnelPings()
	if passed := time.Since(began); passed > time.Second {
		t.Errorf("a start waited %s", passed)
	}
}

func TestARelaysServerWithNoAddressIsAskedOfNobodyElse(t *testing.T) {
	lookup, hosts, ask := lookupServer, hostsFileAddresses, askOutside
	t.Cleanup(func() { lookupServer, hostsFileAddresses, askOutside = lookup, hosts, ask })
	hostsFileAddresses = func(context.Context, string, string) ([]net.IP, error) { return nil, errors.New("not there") }
	var asked atomic.Int32
	askOutside = func(_ context.Context, server string, _ *dns.Msg) (*dns.Msg, error) {
		t.Errorf("asked %s", server)
		return nil, errResolverSilent
	}
	lookupServer = func(context.Context, string, uint16) ([]net.IP, error) {
		asked.Add(1)
		return nil, errors.New("no such name: hunter2")
	}
	lines := captureLogs(t, 2)
	rig := newPassRig(t)
	client := rig.connect(t, pipeCaller{user: rig.user})
	resp := client.send(t, askForRelay("tuic://11111111-1111-1111-1111-111111111111:hunter2@server.test:443?sni=a.test"))
	if resp.OK || resp.Error != string(owntraffic.Unavailable) {
		t.Errorf("answered %+v", resp)
	}
	if asked.Load() == 0 {
		t.Error("the device's resolvers were not asked")
	}
	if said := fmt.Sprint(lines()); strings.Contains(said, "hunter2") || strings.Contains(said, "server.test") {
		t.Errorf("logged %s", said)
	}
}

// Where the user turns logging up, Xray names a download's host as it names a
// session's. The core itself does not, and nobody writes what the link holds.
func TestTheServicesRelayLogsNoLinkAndNoHost(t *testing.T) {
	lines := captureLogs(t, 2)
	rig, server := newPassRig(t), newQuietServer(t)
	client, info := rig.openRelay(t, pipeCaller{user: rig.user}, server.link)
	download(t, info)
	(<-server.taken).Close() // Xray says that the dial failed, and dials again
	(<-server.taken).Close()
	client.conn.Close()
	client.waitClosed(t)
	said := 0
	for _, line := range lines() {
		text := fmt.Sprint(line)
		for _, secret := range []string{"hunter2", "server.test", info.Password} {
			if strings.Contains(text, secret) {
				t.Errorf("logged %s: %s", secret, text)
			}
		}
		if line.Component != "Xray" && strings.Contains(text, "panel.test") {
			t.Errorf("logged the host: %s", text)
		}
		if strings.Contains(text, "past the block") {
			said++
		}
	}
	if said != 1 {
		t.Errorf("said %d times that a relay passes the block", said)
	}
}

func TestTheTrafficBlocksEventSaysThatTheServiceCarriesRelays(t *testing.T) {
	rig := newPassRig(t)
	publishTrafficBlock(true, false, nil, true)
	if text, _ := rig.ctl.trafficBlockJSON.Load().(string); !strings.Contains(text, `"linkRelay":true`) {
		t.Errorf("the event is %s", text)
	}
}
