//go:build windows && !service

package core

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
)

const relayLink = "trojan://pw@127.0.0.1:1?sni=a.test"

func TestARelayIsTheServicesWhereItsBlockHoldsThisProcess(t *testing.T) {
	var asked string
	released := make(chan struct{})
	standInForFetchPasses(t, 7, 7, func(command string, pipe net.Conn) {
		asked = command
		_, _ = io.WriteString(pipe, `{"ok":true,"data":{"id":"theirs","port":7,"user":"u","pass":"p","engine":"xray"}}`+"\n")
		if _, err := pipe.Read(make([]byte, 1)); err != nil {
			t.Errorf("the pipe closed before it was told to end: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
		close(released)
	})
	info, err := OpenLinkRelay(linkrelay.Request{Link: relayLink, Engine: "xray", IdleSec: 45})
	if err != nil || info != (linkrelay.Info{ID: "theirs", Port: 7, User: "u", Password: "p", Engine: "xray"}) {
		t.Fatalf("opened %+v, %v", info, err)
	}
	if want := `{"action":"link_relay","payload":{"link":"` + relayLink + `","engine":"xray","idleSec":45}}` + "\n"; asked != want {
		t.Errorf("asked %s, want %s", asked, want)
	}
	CloseLinkRelay(info.ID)
	select {
	case <-released:
	default:
		t.Error("the close did not wait for the service")
	}
	if closeServiceLinkRelay(info.ID) {
		t.Error("the relay is still known")
	}
}

func TestARelayTheServiceEndedIsForgotten(t *testing.T) {
	end := make(chan struct{})
	standInForFetchPasses(t, 7, 7, func(_ string, pipe net.Conn) {
		_, _ = io.WriteString(pipe, `{"ok":true,"data":{"id":"ended","port":7}}`+"\n")
		<-end
	})
	if _, err := OpenLinkRelay(linkrelay.Request{Link: relayLink}); err != nil {
		t.Fatal(err)
	}
	held, _ := serviceLinkRelayPipes.Load("ended")
	close(end)
	<-held.(*serviceLinkRelayPipe).ended
	if closeServiceLinkRelay("ended") {
		t.Error("the relay is still known")
	}
}

func TestAServiceThatDoesNotEndARelayHoldsNobody(t *testing.T) {
	stuck := make(chan struct{})
	defer close(stuck)
	standInForFetchPasses(t, 7, 7, func(_ string, pipe net.Conn) {
		_, _ = io.WriteString(pipe, `{"ok":true,"data":{"id":"stuck","port":7}}`+"\n")
		<-stuck
	})
	if _, err := OpenLinkRelay(linkrelay.Request{Link: relayLink}); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	CloseLinkRelay("stuck")
	if passed := time.Since(began); passed > linkRelayCloseLimit+time.Second {
		t.Errorf("the close took %s", passed)
	}
}

func TestWhereARelayIsOpened(t *testing.T) {
	for name, c := range map[string]struct {
		running uint32
		answer  string
		here    bool
	}{
		"the block is off":  {7, `{"ok":false,"error":"noEligibleRoute"}`, true},
		"an older service":  {7, `{"ok":false,"error":"unknown action: link_relay"}`, true},
		"a full pipe":       {7, `{"ok":false,"error":"too many connections"}`, true},
		"another user's":    {7, `{"ok":false,"error":"access denied"}`, true},
		"no answer":         {7, "", true},
		"no service":        {0, "", true},
		"refused":           {7, `{"ok":false,"error":"unsupported"}`, false},
		"too many":          {7, `{"ok":false,"error":"too many relays open"}`, false},
		"an answer of none": {7, `{"ok":true}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			standInForFetchPasses(t, c.running, c.running, func(_ string, pipe net.Conn) {
				if c.answer != "" {
					_, _ = fmt.Fprintln(pipe, c.answer)
				}
			})
			info, err := OpenLinkRelay(linkrelay.Request{Link: relayLink})
			if (err == nil) != c.here {
				t.Fatalf("opened %+v, %v", info, err)
			}
			if c.here {
				CloseLinkRelay(info.ID)
				if conn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", info.Port)); err == nil {
					conn.Close()
					t.Error("the relay opened here is not closed")
				}
			} else if strings.Contains(c.answer, "error") && !strings.Contains(c.answer, err.Error()) {
				t.Errorf("the refusal became %v", err)
			}
		})
	}
}

func TestTheServiceIsNotAskedForARelay(t *testing.T) {
	for name, arrange := range map[string]func(*CoreController){
		"by a copy that has none":              func(*CoreController) { useServiceIPC = false },
		"beside a session this process starts": func(ctl *CoreController) { ctl.starts.begin(engineStart{engine: "xray"}) },
	} {
		t.Run(name, func(t *testing.T) {
			ctl := &CoreController{}
			replaceController(t, ctl)
			standInForFetchPasses(t, 7, 7, func(command string, _ net.Conn) { t.Errorf("sent %s", command) })
			arrange(ctl)
			info, err := OpenLinkRelay(linkrelay.Request{Link: relayLink})
			if err != nil {
				t.Fatal(err)
			}
			CloseLinkRelay(info.ID)
		})
	}
}
