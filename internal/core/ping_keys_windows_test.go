//go:build windows && !service && !no_mihomo

package core

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

// The app measures by itself while the service is stopped, and a connect starts
// the service.
func TestASessionOfTheServiceWaitsForThePingsHere(t *testing.T) {
	collectServiceCodes(t)
	link := wireGuardINI("k", "p", "192.0.2.1")
	ping, err := admitPing(context.Background(), link)
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ping.Within, func() {
		time.Sleep(100 * time.Millisecond)
		ping.Done()
	})
	var later *pingsEnd
	standInForFetchPasses(t, 0, 7, func(_ string, pipe net.Conn) {
		if tunnelPings.count != 0 {
			t.Error("the service was asked beside a ping")
		}
		if _, err := admitPing(context.Background(), link); !errors.Is(err, pinger.ErrNotMeasured) {
			t.Errorf("a ping began beside the start: %v", err)
		}
		later = untilNextStart.Load()
		_, _ = io.WriteString(pipe, `{"ok":true}`+"\n")
	})
	if got := globalController.Load().engineStart("mihomo", EngineStartRequest{}); got != glitchCoreResultSuccess {
		t.Fatalf("the start = %d", got)
	}
	if later.Err() == nil {
		t.Error("a run that began beside the start goes on")
	}
	if serviceStarts.Load() != 0 {
		t.Error("the start is still counted")
	}
}

// The service may have a session whose server would answer the relay from then on.
func TestARelayWithATunnelsKeysIsOpenedHereOnlyAtTheServicesWord(t *testing.T) {
	for answer, here := range map[string]bool{
		`{"ok":false,"error":"noEligibleRoute"}`:      true,
		`{"ok":false,"error":"too many connections"}`: false,
		`{"ok":false,"error":"access denied"}`:        false,
		``:                                            false,
	} {
		replaceController(t, &CoreController{})
		standInForFetchPasses(t, 7, 7, func(_ string, pipe net.Conn) { _, _ = io.WriteString(pipe, answer) })
		info, err := OpenLinkRelay(linkrelay.Request{Link: wireGuardINI("k", "p", "127.0.0.1")})
		if (err == nil) != here {
			t.Errorf("%q: opened %+v, %v", answer, info, err)
		}
		if err == nil {
			CloseLinkRelay(info.ID)
		}
		awaitTunnelPings()
		if tunnelPings.count != 0 {
			t.Errorf("%q: %d are still counted", answer, tunnelPings.count)
		}
	}
}

// A change is a start for the keys too: the relay opened here to the server that the
// session changes to would take it from the session with its next connection.
func TestAChangeOfTheServicesSessionEndsTheRelaysHere(t *testing.T) {
	const plain = "trojan://pw@127.0.0.1:1?sni=a.test"
	for name, c := range map[string]struct {
		link string
		ends bool
	}{
		"with a tunnel's keys": {wireGuardINI("k", "p", "127.0.0.1"), true},
		"with none":            {plain, false},
	} {
		t.Run(name, func(t *testing.T) {
			replaceController(t, &CoreController{})
			var relay linkrelay.Info
			listened := false
			standInForFetchPasses(t, 7, 7, func(command string, pipe net.Conn) {
				answer := `{"ok":false,"error":"noEligibleRoute"}`
				switch {
				case strings.Contains(command, `"ping"`):
					answer = `{"ok":true,"data":{"sessionSwapId":true,"sessionSwapOf":true,"sessionSwapMayLack":true}}`
				case strings.Contains(command, `"engine_start"`):
					listened = listens(relay)
					answer = `{"ok":true,"data":{"result":0}}`
				}
				_, _ = io.WriteString(pipe, answer+"\n")
			})
			var err error
			if relay, err = OpenLinkRelay(linkrelay.Request{Link: c.link}); err != nil {
				t.Fatal(err)
			}
			defer CloseLinkRelay(relay.ID)
			change := EngineStartRequest{Opts: map[string]string{sessionSwapOption: "1", sessionSwapIDOption: "x"}}
			if got := globalController.Load().engineStart("mihomo", change); got != glitchCoreResultSuccess {
				t.Fatalf("the change = %d", got)
			}
			if listened == c.ends {
				t.Errorf("the relay listened as the service was asked: %v", listened)
			}
		})
	}
}

func listens(relay linkrelay.Info) bool {
	conn, err := net.DialTCP("tcp4", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relay.Port})
	if err == nil {
		conn.Close()
	}
	return err == nil
}

func TestAnAnswerThatAStartOvertookOpensNoRelayHere(t *testing.T) {
	replaceController(t, &CoreController{})
	standInForFetchPasses(t, 7, 7, func(_ string, pipe net.Conn) {
		endPings() // as a start does
		_, _ = io.WriteString(pipe, `{"ok":false,"error":"noEligibleRoute"}`+"\n")
	})
	info, err := OpenLinkRelay(linkrelay.Request{Link: wireGuardINI("k", "p", "127.0.0.1")})
	if err == nil {
		CloseLinkRelay(info.ID)
		t.Error("the relay was opened beside the session")
	}
	if tunnelPings.count != 0 {
		t.Errorf("%d are still counted", tunnelPings.count)
	}
}

func TestASessionHereWaitsForTheServicesRelay(t *testing.T) {
	replaceController(t, &CoreController{})
	closed := make(chan struct{})
	standInForFetchPasses(t, 7, 7, func(_ string, pipe net.Conn) {
		_, _ = io.WriteString(pipe, `{"ok":true,"data":{"id":"keyed","port":7}}`+"\n")
		_, _ = pipe.Read(make([]byte, 1))
		time.Sleep(100 * time.Millisecond)
		close(closed)
	})
	if _, err := OpenLinkRelay(linkrelay.Request{Link: wireGuardINI("k", "p", "127.0.0.1")}); err != nil {
		t.Fatal(err)
	}
	defer CloseLinkRelay("keyed")
	endPings()
	awaitTunnelPings()
	select {
	case <-closed:
	default:
		t.Error("the session began beside the service's relay")
	}
}
