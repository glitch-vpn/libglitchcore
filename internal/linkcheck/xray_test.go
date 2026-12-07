//go:build !no_xray

package linkcheck

import (
	"context"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	xrayLog "github.com/xtls/xray-core/common/log"
)

func TestXrayStartParity(t *testing.T) {
	testStartParity(t, "xray", buildXrayStart)
}

func buildXrayStart(link, fingerprint string) error {
	// Use the full start profile but leave the server host to dial time.
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		return err
	}
	xrayconfig.ApplyDNS(res.Config, dnsconfig.Config{}, xrayconfig.RoutingProfile{})
	if _, err := xrayconfig.ApplyProxyInbound(res.Config, 1080, "", ""); err != nil {
		return err
	}
	xrayconfig.ApplySniffing(res.Config, true, false)
	cfg, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, fingerprint)
	if err != nil {
		return err
	}
	inst, err := xraydialer.NewSession(context.Background(), cfg)
	if err != nil {
		xraydialer.Release()
		return err
	}
	xraydialer.EndSession(inst)
	_ = inst.Close()
	xraydialer.Release()
	return nil
}

func BenchmarkCheckXray(b *testing.B) {
	xrayLog.RegisterHandler(discardXrayLog{})
	benchmarkCheck(b, checkXray)
}

type discardXrayLog struct{}

func (discardXrayLog) Handle(xrayLog.Message) {}
