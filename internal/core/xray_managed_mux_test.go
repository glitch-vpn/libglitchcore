//go:build !no_xray

package core

import (
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/xtls/xray-core/features/outbound"
	vmessOutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
)

func TestXrayMuxNegativeXUDPBypassesTCPPool(t *testing.T) {
	const link = "vmess://01234567-89ab-cdef-0123-456789abcdef@127.0.0.1:1"
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := xrayconfig.ApplyMux(res.Config, res.OutboundTags, res.VisionTags, 8, -1); err != nil {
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
	defer xraydialer.Release()
	defer inst.Close()
	if err := attachXrayMultiplex(inst, nil, xrayUDPMuxBypassTags(res.OutboundTags, engineOpts{muxConcurrency: 8, xudpConcurrency: -1})); err != nil {
		t.Fatal(err)
	}
	manager := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	handler, ok := manager.GetHandler(xrayconfig.OutboundTag).(*managedMuxHandler)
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
