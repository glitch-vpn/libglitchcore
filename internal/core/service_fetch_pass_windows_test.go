//go:build service && windows

package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/metacubex/sing/common/control"
	"github.com/miekg/dns"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

const askForPanel = `{"action":"fetch_pass","payload":{"host":"panel.test","port":443}}`

// passRig is a service with the block on and kept, and a host that takes one
// connection at a time.
type passRig struct {
	service    *glitchService
	user       *windows.SID
	ctl        *CoreController
	identities *fakeIdentities
	reached    chan net.Conn // the host's end of each connection
}

func newPassRig(t *testing.T) *passRig {
	t.Helper()
	rig := &passRig{user: madeUpUserSID(t, "1001"), ctl: &CoreController{}, identities: injectIdentities(t), reached: make(chan net.Conn, 4)}
	replaceController(t, rig.ctl)
	rig.service = servedService(t, rig.user)
	previous := outsideTunnel
	outsideTunnel = fetchPassNetwork{
		lookup: func(context.Context, string, uint16) ([]net.IP, error) { return []net.IP{net.IPv4(1, 1, 1, 1)}, nil },
		connector: func(uint16) (func(context.Context, netip.AddrPort) (net.Conn, error), error) {
			return func(context.Context, netip.AddrPort) (net.Conn, error) {
				near, far := net.Pipe()
				rig.reached <- far
				return near, nil
			}, nil
		},
	}
	trafficBlockMu.Lock()
	block := trafficBlock
	trafficBlock = trafficBlockHold{known: true, on: true, record: trafficBlockRecord{Present: true, Choice: true}}
	trafficBlockMu.Unlock()
	t.Cleanup(func() {
		outsideTunnel = previous
		trafficBlockMu.Lock()
		trafficBlock = block
		trafficBlockMu.Unlock()
	})
	return rig
}

func (r *passRig) connect(t *testing.T, caller pipeCaller) *commandPipeClient {
	t.Helper()
	return startCommandPipe(t, r.service.access, r.service.commandConnections, r.identities, caller)
}

// open is a pass that carries.
func (r *passRig) open(t *testing.T, caller pipeCaller) (*commandPipeClient, net.Conn) {
	t.Helper()
	client := r.connect(t, caller)
	if resp := client.send(t, askForPanel); !resp.OK {
		t.Fatalf("refused: %s", resp.Error)
	}
	host := <-r.reached
	t.Cleanup(func() { host.Close() })
	go fmt.Fprint(host, "x")
	if _, err := io.ReadFull(client.conn, make([]byte, 1)); err != nil {
		t.Fatalf("nothing is carried: %v", err)
	}
	return client, host
}

// silence makes every connect wait for its end.
func (r *passRig) silence() (dialing chan struct{}) {
	dialing = make(chan struct{}, 4)
	outsideTunnel.connector = func(uint16) (func(context.Context, netip.AddrPort) (net.Conn, error), error) {
		return func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
			dialing <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}, nil
	}
	return dialing
}

// The provider's name goes to nobody new unless the client says whom the user
// chose, or that it is nobody.
func TestFetchPassAsksTheResolversItsClientNames(t *testing.T) {
	for _, test := range []struct{ servers, asked string }{
		{``, ""}, {`,"servers":[]`, "https://1.1.1.1/dns-query"}, {`,"servers":["9.9.9.9"]`, "9.9.9.9"},
	} {
		t.Run(test.servers, func(t *testing.T) {
			rig := newPassRig(t)
			outsideTunnel.lookup = func(context.Context, string, uint16) ([]net.IP, error) { return nil, errResolverSilent }
			asked := make(chan string, 4)
			ask := askOutside
			t.Cleanup(func() { askOutside = ask })
			askOutside = func(_ context.Context, server string, query *dns.Msg) (*dns.Msg, error) {
				asked <- server
				answer := new(dns.Msg).SetReply(query)
				answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "panel.test.", Rrtype: dns.TypeA}, A: net.IPv4(1, 1, 1, 1)}}
				return answer, nil
			}
			resp := rig.connect(t, pipeCaller{user: rig.user}).send(t, strings.Replace(askForPanel, `443`, `443`+test.servers, 1))
			if resp.OK != (test.asked != "") {
				t.Fatalf("answered %+v", resp)
			}
			if test.asked == "" {
				if len(asked) != 0 {
					t.Fatalf("asked %s", <-asked)
				}
				return
			}
			(<-rig.reached).Close()
			if got := <-asked; got != test.asked || len(asked) != 0 {
				t.Fatalf("asked %s, want %s", got, test.asked)
			}
		})
	}
}

func noFetchPass() bool {
	return currentFetchPass.Load() == nil
}

func requireBothClosed(t *testing.T, client *commandPipeClient, host net.Conn) {
	t.Helper()
	_ = host.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := host.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("the host's connection stayed open: %v", err)
	}
	client.waitClosed(t)
	if !noFetchPass() {
		t.Fatal("the pass is still registered")
	}
}

func TestFetchPassCarriesAndLeavesTheCommandLoop(t *testing.T) {
	rig := newPassRig(t)
	client, host := rig.open(t, pipeCaller{user: rig.user})
	// Neither read as a command nor bounded as one.
	previous := maxCommandBytes
	maxCommandBytes = 64
	t.Cleanup(func() { maxCommandBytes = previous })
	sent := strings.Repeat(`{"action":"ping"}`+"\n", 100)
	go io.WriteString(client.conn, sent)
	got := make([]byte, len(sent))
	_ = host.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(host, got); err != nil || string(got) != sent {
		t.Fatalf("the host read %d bytes, %v", len(got), err)
	}
}

func TestFetchPassIsRefused(t *testing.T) {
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
		"during a change":          func(rig *passRig) { rig.ctl.starts.begin(engineStart{}) },
		"with the link up":         session(liveness.StateUp),
		"with the link unknown":    session(liveness.StateUnknown),
		"with the user unreadable": func(rig *passRig) { rig.service.access.trafficHidden = true },
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			arrange(rig)
			for _, caller := range []pipeCaller{{user: rig.user}, {user: madeUpUserSID(t, "500"), administrator: true}} {
				if resp := rig.connect(t, caller).send(t, askForPanel); resp.OK || resp.Error != string(owntraffic.NoEligibleRoute) {
					t.Fatalf("answered %+v", resp)
				}
			}
			if len(rig.reached) != 0 || !noFetchPass() {
				t.Fatal("a refused pass left something")
			}
		})
	}
	t.Run("to another user", func(t *testing.T) {
		rig := newPassRig(t)
		if resp := rig.connect(t, pipeCaller{user: madeUpUserSID(t, "1002")}).send(t, askForPanel); resp.OK || resp.Error != accessDeniedReply {
			t.Fatalf("answered %+v", resp)
		}
	})
	t.Run("without a port", func(t *testing.T) {
		rig := newPassRig(t)
		if resp := rig.connect(t, pipeCaller{user: rig.user}).send(t, `{"action":"fetch_pass","payload":{"host":"panel.test"}}`); resp.OK || !noFetchPass() {
			t.Fatalf("answered %+v", resp)
		}
	})
}

func TestFetchPassIsAllowedOverADeadLink(t *testing.T) {
	rig := newPassRig(t)
	s := &engineSession{x: rig.ctl, engine: "xray"}
	s.linkState.Store(int32(liveness.StateDown))
	rig.ctl.current.Store(s)
	rig.open(t, pipeCaller{user: rig.user})
}

func TestASecondFetchPassIsRefusedAndTheNextOneIsNot(t *testing.T) {
	rig := newPassRig(t)
	first, host := rig.open(t, pipeCaller{user: rig.user})
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if resp := rig.connect(t, pipeCaller{user: system}).send(t, askForPanel); resp.OK {
		t.Fatal("two passes at a time")
	}
	first.conn.Close()
	requireBothClosed(t, first, host)
	rig.open(t, pipeCaller{user: rig.user})
}

func TestFetchPassEnds(t *testing.T) {
	administrator := pipeCaller{user: madeUpUserSID(t, "500"), administrator: true}
	dispatch := func(action, payload string) func(*testing.T, *passRig, *commandPipeClient, net.Conn) {
		return func(*testing.T, *passRig, *commandPipeClient, net.Conn) {
			dispatchCommand(pipeCommand{Action: action, Payload: json.RawMessage(payload)})
		}
	}
	for name, end := range map[string]func(*testing.T, *passRig, *commandPipeClient, net.Conn){
		"with its pipe":                   func(_ *testing.T, _ *passRig, client *commandPipeClient, _ net.Conn) { client.conn.Close() },
		"with the host's connection":      func(_ *testing.T, _ *passRig, _ *commandPipeClient, host net.Conn) { host.Close() },
		"with a set of the traffic block": dispatch("set_traffic_block", `{"request":"{\"on\":true,\"keep\":true,\"trial\":1}"}`),
		"with a repair": func(t *testing.T, _ *passRig, _ *commandPipeClient, _ net.Conn) {
			previous := openEngineToSync
			openEngineToSync = func() (windows.Handle, error) { return 0, errors.New("no engine in a test") }
			t.Cleanup(func() { openEngineToSync = previous })
			_ = syncTrafficBlock()
		},
		"with a start": func(t *testing.T, rig *passRig, _ *commandPipeClient, _ net.Conn) {
			_, _, done, err := rig.ctl.beginStart(engineStart{engine: "xray"}, 0)
			if err != nil {
				t.Fatal(err)
			}
			done()
		},
		"with a suspend": func(*testing.T, *passRig, *commandPipeClient, net.Conn) { onPowerEvent(powerEventSuspend) },
		"with another user": func(t *testing.T, rig *passRig, _ *commandPipeClient, _ net.Conn) {
			rig.service.access.changeServedUser(madeUpUserSID(t, "1002"), rig.service.onServedUserChange)
		},
		"with a user who cannot be read": func(_ *testing.T, rig *passRig, _ *commandPipeClient, _ net.Conn) {
			rig.service.onActiveUserUnreadable()
		},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			// An administrator's own connection outlives a change of user.
			client, host := rig.open(t, administrator)
			end(t, rig, client, host)
			if name != "with the host's connection" {
				requireBothClosed(t, client, host)
				return
			}
			client.waitClosed(t)
		})
	}
}

func TestTheServiceManagerEndsAFetchPassWithoutTheBlocksLock(t *testing.T) {
	for name, request := range map[string]svc.ChangeRequest{
		"suspend": {Cmd: svc.PowerEvent, EventType: powerEventSuspend},
		"stop":    {Cmd: svc.Stop},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			client, host := rig.open(t, pipeCaller{user: rig.user})
			ctx, cancel := context.WithCancel(context.Background())
			requests, statuses := make(chan svc.ChangeRequest), make(chan svc.Status, 2)
			answering := make(chan struct{})
			go func() {
				defer close(answering)
				rig.service.answerServiceManager(ctx, cancel, requests, statuses, func() {})
			}()
			defer func() { cancel(); <-answering }()
			if running := <-statuses; running.State != svc.Running || running.Accepts&svc.AcceptPowerEvent == 0 {
				t.Fatalf("reported %+v", running)
			}
			// A command holds both while it changes the filters.
			rig.service.access.mu.RLock()
			defer rig.service.access.mu.RUnlock()
			trafficBlockMu.Lock()
			defer trafficBlockMu.Unlock()
			requests <- request
			requireBothClosed(t, client, host)
		})
	}
}

func TestASuspendDuringTheAdmissionEndsTheFetchPass(t *testing.T) {
	rig := newPassRig(t)
	rig.ctl.starts.mu.Lock() // the check waits for it
	admitted := make(chan pipeResponse, 1)
	go func() { admitted <- admitFetchPass(rig.ctl, json.RawMessage(`{"host":"panel.test","port":443}`)) }()
	for deadline := time.Now().Add(5 * time.Second); noFetchPass() && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	onPowerEvent(powerEventSuspend)
	rig.ctl.starts.mu.Unlock()
	resp := <-admitted
	if resp.pass == nil {
		t.Fatalf("answered %+v", resp)
	}
	defer resp.pass.release()
	if resp.pass.ctx.Err() == nil {
		t.Fatal("the pass outlived the suspend")
	}
}

// Bound to the loopback adapter, or to none, a socket for a public address
// sends nothing out of the machine.
func TestFetchPassBindsItsSocketToTheAdapter(t *testing.T) {
	const loopback, missing = 1, 0xfffff0
	for name, family := range map[string]struct {
		network, address string
		level, option    int
	}{
		"IPv4": {"tcp4", "203.0.113.1:443", windows.IPPROTO_IP, control.IP_UNICAST_IF},
		"IPv6": {"tcp6", "[2001:db8::1]:443", windows.IPPROTO_IPV6, control.IPV6_UNICAST_IF},
	} {
		t.Run(name, func(t *testing.T) {
			var bound int
			var bindErr error
			previous := bindFetchPass
			defer func() { bindFetchPass = previous }()
			bindFetchPass = func(index int) control.Func {
				bind := previous(index)
				return func(network, address string, conn syscall.RawConn) error {
					bound = 0
					bindErr = bind(network, address, conn)
					_ = conn.Control(func(socket uintptr) {
						bound, _ = windows.GetsockoptInt(windows.Handle(socket), family.level, family.option)
					})
					return bindErr
				}
			}
			dial := func(index uint32) error {
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				defer cancel()
				conn, err := connectorOver(physicalAdapter{index: index}, family.network)(ctx, netip.MustParseAddrPort(family.address))
				if conn != nil {
					conn.Close()
				}
				return err
			}
			if _ = dial(loopback); bindErr != nil || bound != loopback {
				t.Fatalf("bound to %#x, %v", bound, bindErr)
			}
			if err := dial(missing); bindErr == nil || !errors.Is(err, bindErr) {
				t.Fatalf("the bind failed with %v, the dial with %v", bindErr, err)
			}
		})
	}
}

func TestFetchPassEndsWithTheService(t *testing.T) {
	rig := newPassRig(t)
	server, client := net.Pipe()
	defer client.Close()
	rig.identities.callers.Store(server, pipeCaller{user: rig.user})
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleCommandConnection(ctx, server, rig.service.access, rig.service.commandConnections)
	}()
	command := &commandPipeClient{conn: client, replies: bufio.NewScanner(client), done: done}
	if resp := command.send(t, askForPanel); !resp.OK {
		t.Fatal(resp.Error)
	}
	host := <-rig.reached
	stop()
	requireBothClosed(t, command, host)
}

func TestFetchPassEndsAtItsLimit(t *testing.T) {
	rig := newPassRig(t)
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		resp := admitFetchPass(rig.ctl, json.RawMessage(`{"host":"panel.test","port":443}`))
		if !resp.OK {
			t.Fatal(resp.Error)
		}
		near, client := net.Pipe()
		defer client.Close()
		// The bubble may not hold a connection made outside it.
		previous := outsideTunnel
		defer func() { outsideTunnel = previous }()
		outsideTunnel.connector = func(uint16) (func(context.Context, netip.AddrPort) (net.Conn, error), error) {
			return func(context.Context, netip.AddrPort) (net.Conn, error) {
				outbound, _ := net.Pipe()
				return outbound, nil
			}, nil
		}
		resp.pass.serve(context.Background(), near, func(resp pipeResponse) {
			if !resp.OK {
				t.Error(resp.Error)
			}
		})
		if passed := time.Since(began); passed != fetchPassLimit {
			t.Fatalf("ended after %s", passed)
		}
	})
}

func TestFetchPassEndsWhileItDials(t *testing.T) {
	rig := newPassRig(t)
	dialing := rig.silence()
	t.Run("the caller is told", func(t *testing.T) {
		client := rig.connect(t, pipeCaller{user: rig.user})
		go fmt.Fprintln(client.conn, askForPanel)
		<-dialing
		endFetchPass()
		_ = client.conn.SetDeadline(time.Now().Add(time.Second))
		if resp := client.reply(t); resp.OK || resp.Error != string(owntraffic.Stale) {
			t.Fatalf("answered %+v", resp)
		}
		client.waitClosed(t)
	})
	t.Run("a change of user does not wait", func(t *testing.T) {
		client := rig.connect(t, pipeCaller{user: rig.user})
		go fmt.Fprintln(client.conn, askForPanel)
		<-dialing
		began := time.Now()
		rig.service.access.changeServedUser(madeUpUserSID(t, "1002"), rig.service.onServedUserChange)
		if passed := time.Since(began); passed > time.Second {
			t.Fatalf("the change took %s", passed)
		}
		client.waitClosed(t)
	})
}

func TestFetchPassRefusesWhatCameBeforeItsAnswer(t *testing.T) {
	rig := newPassRig(t)
	dialing := rig.silence()
	t.Run("with the command", func(t *testing.T) {
		client := rig.connect(t, pipeCaller{user: rig.user})
		go io.WriteString(client.conn, askForPanel+"\nGET / HTTP/1.1\r\n")
		client.waitClosed(t)
	})
	t.Run("behind it", func(t *testing.T) {
		client := rig.connect(t, pipeCaller{user: rig.user})
		fmt.Fprintln(client.conn, askForPanel)
		<-dialing
		go io.WriteString(client.conn, "GET / HTTP/1.1\r\n")
		_ = client.conn.SetDeadline(time.Now().Add(time.Second))
		if resp := client.reply(t); resp.OK {
			t.Fatal("granted")
		}
		client.waitClosed(t)
	})
	if !noFetchPass() || len(rig.reached) != 0 {
		t.Fatal("a refused pass left something")
	}
}

func TestFetchPassLogsNoHost(t *testing.T) {
	lines := captureLogs(t, 2)
	rig := newPassRig(t)
	client, host := rig.open(t, pipeCaller{user: rig.user})
	client.conn.Close()
	requireBothClosed(t, client, host)
	said := fmt.Sprint(lines())
	if strings.Contains(said, "panel.test") || strings.Count(said, "past the block") != 1 {
		t.Fatalf("logged %s", said)
	}
}

// A real pipe is in message mode, unlike net.Pipe, and closes with bytes the
// client has not read yet.
func TestFetchPassDeliversTheWholeAnswerOverARealPipe(t *testing.T) {
	rig := newPassRig(t)
	name := fmt.Sprintf(`\\.\pipe\libglitchcore-test-%d`, time.Now().UnixNano())
	config := servicePipeConfig(nil, true)
	config.SecurityDescriptor = ""
	listener, err := winio.ListenPipe(name, config)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		server, err := listener.Accept()
		if err != nil {
			return
		}
		rig.identities.callers.Store(server, pipeCaller{user: rig.user})
		handleCommandConnection(context.Background(), server, rig.service.access, rig.service.commandConnections)
	}()
	client, err := dialPipeAtIdentification(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintln(client, askForPanel)
	host := <-rig.reached
	reader := bufio.NewReader(client)
	if line, err := reader.ReadString('\n'); err != nil || !strings.Contains(line, `"ok":true`) {
		t.Fatalf("answered %q, %v", line, err)
	}
	request := strings.Repeat("a", 100_000)
	go io.WriteString(client, request)
	got := make([]byte, len(request))
	if _, err := io.ReadFull(host, got); err != nil || string(got) != request {
		t.Fatalf("the host read otherwise: %v", err)
	}
	body := bytes.Repeat([]byte("0123456789"), 100_000)
	go func() {
		_, _ = host.Write(body)
		host.Close()
	}()
	time.Sleep(50 * time.Millisecond)
	received, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(received, body) {
		t.Fatalf("received %d of %d bytes, %v", len(received), len(body), err)
	}
	<-done
}
