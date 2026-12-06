//go:build !no_xray

package core

import (
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	vmessOutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/transport"
)

func newXrayMuxTestHandler(t *testing.T, link string, opts engineOpts) outbound.Handler {
	t.Helper()
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := xrayconfig.ApplyMux(res.Config, res.OutboundTags, res.VisionTags, opts.muxConcurrency, opts.xudpConcurrency); err != nil {
		t.Fatal(err)
	}
	cfg, err := res.Config.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := xraydialer.NewProbe(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(xraydialer.Release)
	t.Cleanup(func() { _ = inst.Close() })
	if err := attachXrayMultiplex(inst, nil, xrayMuxTags(res.OutboundTags, opts)); err != nil {
		t.Fatal(err)
	}
	manager := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	return manager.GetHandler(xrayconfig.OutboundTag)
}

func TestXrayMuxNegativeXUDPBypassesTCPPool(t *testing.T) {
	const link = "vmess://01234567-89ab-cdef-0123-456789abcdef@127.0.0.1:1"
	handler, ok := newXrayMuxTestHandler(t, link, engineOpts{muxConcurrency: 8, xudpConcurrency: -1}).(*managedMuxHandler)
	if !ok || handler.plain == nil || handler.managed || handler.settings.GetConcurrency() != 8 {
		t.Fatal("negative XUDP must add an unpooled UDP handler without replacing native TCP multiplex")
	}
	settings, err := handler.plain.ProxySettings().GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if settings.(*vmessOutbound.Config).GetMultiplex() != nil {
		t.Fatal("UDP fallback still has multiplex enabled")
	}
}

type xrayMuxErrorFeedback struct{ err error }

func (f *xrayMuxErrorFeedback) SubmitError(err error) { f.err = err }

func TestXrayMuxRejectsUDP443WithoutNativePools(t *testing.T) {
	const link = "vless://01234567-89ab-cdef-0123-456789abcdef@127.0.0.1:1"
	for _, tt := range []struct {
		name, link string
		opts       engineOpts
	}{
		{"both pools off", link, engineOpts{muxConcurrency: -1, xudpConcurrency: -1}},
		{"vision without XUDP", link + "?security=tls&flow=xtls-rprx-vision", engineOpts{muxConcurrency: 8}},
		{"no native multiplex", "ss://aes-128-gcm:test-password@127.0.0.1:1", engineOpts{muxConcurrency: 8}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			handler, ok := newXrayMuxTestHandler(t, tt.link, tt.opts).(*managedMuxHandler)
			if !ok || handler.settings != nil {
				t.Fatal("expected a UDP/443 guard with no native pools")
			}
			var feedback xrayMuxErrorFeedback
			ctx := session.TrackedConnectionError(t.Context(), &feedback)
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
				Target: xrayNet.UDPDestination(xrayNet.LocalHostIP, 443),
			}})
			handler.Dispatch(ctx, &transport.Link{})
			if feedback.err == nil || feedback.err.Error() != "XUDP rejected UDP/443 traffic" {
				t.Fatalf("UDP/443 rejection: %v", feedback.err)
			}
		})
	}
	t.Run("mux not requested", func(t *testing.T) {
		if _, ok := newXrayMuxTestHandler(t, link, engineOpts{}).(*managedMuxHandler); ok {
			t.Fatal("mux off must not add a UDP/443 guard")
		}
	})
}
