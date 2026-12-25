//go:build windows && !service && !no_mihomo

package core

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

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
