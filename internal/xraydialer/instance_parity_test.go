//go:build !no_xray

package xraydialer

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
)

func pingConfig(t *testing.T) *xrayCore.Config {
	t.Helper()
	res, err := xrayconfig.BuildProbeConfig(context.Background(), "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:1?type=tcp&security=tls#s")
	if err != nil {
		t.Fatal(err)
	}
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, "")
	if err != nil {
		t.Fatal(err)
	}
	instance.StripLogApp(built)
	return built
}

func TestAProbesInstanceIsXraysOwn(t *testing.T) {
	t.Cleanup(ForgetGeoLists) // xray's constructor leaves its client in the system dialer
	for name, config := range map[string]func(*testing.T) *xrayCore.Config{
		"a ping": pingConfig,
		"with every feature left to its default": func(*testing.T) *xrayCore.Config {
			return &xrayCore.Config{App: []*serial.TypedMessage{
				serial.ToTypedMessage(&dispatcher.Config{}),
				serial.ToTypedMessage(&proxyman.InboundConfig{}),
				serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			theirs, err := xrayCore.New(config(t))
			if err != nil {
				t.Fatal(err)
			}
			defer theirs.Close()
			ours, err := NewProbe(config(t), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer Close(ours)

			features := func(inst *xrayCore.Instance) (types []string) {
				list := reflect.ValueOf(inst).Elem().FieldByName("features")
				for i := range list.Len() {
					types = append(types, list.Index(i).Elem().Type().String())
				}
				return types
			}
			if got, want := features(ours), features(theirs); !slices.Equal(got, want) {
				t.Errorf("a probe has the features %q, xray's own %q", got, want)
			}
			a, b := reflect.ValueOf(ours).Elem(), reflect.ValueOf(theirs).Elem()
			for i := range a.NumField() {
				if a.Field(i).IsZero() != b.Field(i).IsZero() {
					t.Errorf("only one of the two constructors sets %s", a.Type().Field(i).Name)
				}
			}
		})
	}
}

func TestAProbeLacksNoDependency(t *testing.T) {
	config := pingConfig(t)
	config.App = append(config.App, serial.ToTypedMessage(&router.Config{BalancingRule: []*router.BalancingRule{{Tag: "b", OutboundSelector: []string{"proxy"}, Strategy: "leastping"}}}))
	if inst, err := NewProbe(config, nil); err == nil {
		_ = Close(inst)
		t.Error("a balancer with no observatory was built")
	}
}
