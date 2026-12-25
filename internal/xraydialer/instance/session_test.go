//go:build !no_xray

package instance

import (
	"context"
	"errors"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	dnsApp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/types/known/wrapperspb"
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

// duringConstruction runs while an instance that has an outbound with
// StringValue settings is being constructed.
var duringConstruction func()

func init() {
	common.Must(common.RegisterConfig((*wrapperspb.StringValue)(nil), func(context.Context, any) (any, error) {
		duringConstruction()
		return nil, errors.New("only its construction is wanted")
	}))
}

func TestProbeBeingBuiltLeavesTheSessionItsResolver(t *testing.T) {
	const host = "named.session"
	want := []byte{192, 0, 2, 7}
	apps := func() []*serial.TypedMessage {
		return []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		}
	}
	inst, err := NewSession(context.Background(), &xrayCore.Config{App: append(apps(), serial.ToTypedMessage(&dnsApp.Config{
		StaticHosts: []*dnsApp.Config_HostMapping{{
			Domain: &geodata.DomainRule{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: host}}},
			Ip:     [][]byte{want},
		}},
	}))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Close(); EndSession(inst) })

	asked, reloads := false, 0
	platform.RegisterEnvReload(func() error { reloads++; return nil }) // runs it once
	duringConstruction = func() {
		asked = true
		ips, err := internet.LookupForIP(host, internet.DomainStrategy_USE_IP4, nil)
		if err != nil || len(ips) != 1 || !ips[0].Equal(want) {
			t.Errorf("a direct site of the session looked up while a probe is built = %v, %v; want the session's own answer", ips, err)
		}
	}
	_, _ = NewProbe(&xrayCore.Config{App: apps(), Outbound: []*xrayCore.OutboundHandlerConfig{{
		Tag: "probe", ProxySettings: serial.ToTypedMessage(wrapperspb.String("")),
	}}}, nil)
	if !asked {
		t.Fatal("the probe's outbound was not constructed")
	}
	if reloads != 1 {
		t.Error("the probe had xray read its environment again under the session")
	}
}
