//go:build windows && !service

package core

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
)

// standInForFetchPasses serves one command connection as process servedBy.
func standInForFetchPasses(t *testing.T, running, servedBy uint32, serve func(command string, pipe net.Conn)) {
	t.Helper()
	previousDial, previousLookUp, previousIPC := dialServiceCommand, lookUpServiceProcessID, useServiceIPC
	t.Cleanup(func() {
		dialServiceCommand, lookUpServiceProcessID, useServiceIPC = previousDial, previousLookUp, previousIPC
	})
	useServiceIPC = true
	lookUpServiceProcessID = func() (uint32, error) {
		if running == 0 {
			return 0, errServiceNotRunning
		}
		return running, nil
	}
	dialServiceCommand = func(string, time.Duration) (net.Conn, uint32, error) {
		server, client := net.Pipe()
		go func() {
			defer server.Close()
			command, err := bufio.NewReader(server).ReadString('\n')
			if err == nil {
				serve(command, server)
			}
		}()
		return client, servedBy, nil
	}
}

func openFetchPass(t *testing.T) (dial func() (net.Conn, error)) {
	t.Helper()
	raw, err := OpenFetchPassJSON([]byte(`{"host":"panel.test","port":443}`))
	if err != nil {
		t.Fatal(err)
	}
	var listener linkrelay.SingleUseInfo
	if err := json.Unmarshal(raw, &listener); err != nil {
		t.Fatal(err)
	}
	return func() (net.Conn, error) {
		dialer, err := xproxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", listener.Port), &xproxy.Auth{User: listener.User, Password: listener.Password}, xproxy.Direct)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := dialer.Dial("tcp", "panel.test:443")
		if err == nil {
			t.Cleanup(func() { conn.Close() })
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		}
		return conn, err
	}
}

func TestFetchPassKeepsTheBytesBehindTheServicesAnswer(t *testing.T) {
	var asked string
	standInForFetchPasses(t, 7, 7, func(command string, pipe net.Conn) {
		asked = command
		_, _ = io.WriteString(pipe, "{\"ok\":true}\nhello")
		_, _ = io.Copy(pipe, pipe)
	})
	conn, err := openFetchPass(t)()
	if err != nil {
		t.Fatal(err)
	}
	if asked != `{"action":"fetch_pass","payload":{"host":"panel.test","port":443}}`+"\n" {
		t.Fatalf("asked %s", asked)
	}
	if _, err := io.WriteString(conn, " again"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hello again"))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "hello again" {
		t.Fatalf("read %q, %v", got, err)
	}
}

// No choice of a resolver and nothing said of one are told apart.
func TestFetchPassTellsTheServiceWhichResolversAreChosen(t *testing.T) {
	for _, request := range []string{
		`{"host":"panel.test","port":443}`,
		`{"host":"panel.test","port":443,"servers":[]}`,
		`{"host":"panel.test","port":443,"servers":["9.9.9.9"]}`,
	} {
		target, err := readFetchPassTarget([]byte(request))
		if err != nil {
			t.Fatal(err)
		}
		service, client := net.Pipe()
		asked := make(chan string, 1)
		go func() {
			command, _ := bufio.NewReader(service).ReadString('\n')
			asked <- command
			service.Close()
		}()
		_, _ = askFetchPass(client, time.Now().Add(5*time.Second), target)
		if want, got := `{"action":"fetch_pass","payload":`+request+"}\n", <-asked; got != want {
			t.Errorf("asked %s, want %s", got, want)
		}
	}
}

func TestFetchPassNamesWhatTheServiceRefused(t *testing.T) {
	for name, test := range map[string]struct {
		servedBy uint32
		answer   string
		reply    byte
	}{
		"its reason":            {7, `{"ok":false,"error":"addressRejected"}`, 0x85},
		"the pipe's refusal":    {7, `{"ok":false,"error":"access denied"}`, 0x81},
		"an older service":      {7, `{"ok":false,"error":"unknown action: fetch_pass"}`, 0x81},
		"no answer":             {7, "", 0x81},
		"a service that is new": {8, `{"ok":true}`, 0x87},
	} {
		t.Run(name, func(t *testing.T) {
			standInForFetchPasses(t, 7, test.servedBy, func(_ string, pipe net.Conn) {
				if test.answer != "" {
					_, _ = io.WriteString(pipe, test.answer+"\n")
				}
			})
			_, err := openFetchPass(t)()
			if err == nil {
				t.Fatal("a refused pass was carried")
			}
			if want := fmt.Sprintf("unknown code: %d", test.reply); !strings.Contains(err.Error(), want) {
				t.Fatalf("dial = %v, want %s", err, want)
			}
		})
	}
}

func TestFetchPassIsRefusedWithoutTheService(t *testing.T) {
	standInForFetchPasses(t, 0, 0, func(string, net.Conn) {})
	if _, err := OpenFetchPassJSON([]byte(`{"host":"panel.test","port":443}`)); err == nil {
		t.Fatal("a pass was opened with no service to ask")
	}
}
