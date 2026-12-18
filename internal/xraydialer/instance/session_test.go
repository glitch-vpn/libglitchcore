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

func TestSystemDialerAllowsOneSessionAtATime(t *testing.T) {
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
		t.Cleanup(func() { _ = inst.Close(); EndSession(inst) })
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
	if _, err := start(valid()); err == nil {
		t.Fatal("a second session was built before the first closed")
	}
	want("a second request while the first runs", first)
	_ = first.Close()
	EndSession(first)
	if _, err := start(&xrayCore.Config{App: []*serial.TypedMessage{{Type: "no.such.app"}}}); err == nil {
		t.Fatal("a config with no such app was built")
	}
	second := session()
	want("the first one ended", second)
}
