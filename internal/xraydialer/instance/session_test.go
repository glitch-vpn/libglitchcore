//go:build !no_xray

package instance

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
)

// Two sessions live at once while one takes the place of the other. The
// system dialer is the newer one's, the older one's again when the newer is
// dropped, and an end of the older moves nothing.
func TestSystemDialerFollowsTheNewestLiveSession(t *testing.T) {
	start := func(config *xrayCore.Config) (*xrayCore.Instance, error) {
		return NewSession(context.Background(), config)
	}
	valid := func() *xrayCore.Config {
		return &xrayCore.Config{App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		}}
	}
	session := func() *xrayCore.Instance {
		t.Helper()
		inst, err := start(valid())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { EndSession(inst); _ = inst.Close() })
		return inst
	}
	want := func(when string, inst *xrayCore.Instance) {
		t.Helper()
		if system.inst != inst {
			t.Errorf("%s: the system dialer works through another instance", when)
		}
	}

	first := session()
	want("one session", first)
	if _, err := start(&xrayCore.Config{App: []*serial.TypedMessage{{Type: "no.such.app"}}}); err == nil {
		t.Fatal("a config with no such app was built")
	}
	want("a second one that could not be built", first)
	dropped := session()
	want("two sessions", dropped)
	EndSession(dropped)
	want("the second one dropped", first)
	second := session()
	EndSession(first)
	want("the first one ended", second)
	if len(sessions) != 1 {
		t.Errorf("%d sessions are kept, want 1", len(sessions))
	}
}
