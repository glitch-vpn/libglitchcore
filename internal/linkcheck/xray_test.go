//go:build !no_xray

package linkcheck

import (
	"context"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	xrayLog "github.com/xtls/xray-core/common/log"
)

func TestXrayStartParity(t *testing.T) {
	testStartParity(t, "xray", buildXrayStart)
}

func TestXrayLaterHopParity(t *testing.T) {
	testLaterHopParity(t, func(r Result) linkverdict.Verdict { return r.Xray }, func(link, fingerprint string) error {
		const first = "ss://chacha20-ietf-poly1305:fixture-password@192.0.2.11:8388#first"
		res, err := xrayconfig.BuildConfigPreResolvedBy([]string{chainPoolLink}, xrayconfig.BalancerOptions{}, chainProfile(first, link), "none", nil)
		if err != nil {
			return err
		}
		return buildXrayStartProfile(res, fingerprint)
	})
}

func buildXrayStart(link, fingerprint string) error {
	// Use the full start profile but leave the server host to dial time.
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		return err
	}
	return buildXrayStartProfile(res, fingerprint)
}

func buildXrayStartProfile(res *xrayconfig.BuildResult, fingerprint string) error {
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
		xraydialer.ForgetGeoLists()
		return err
	}
	xraydialer.EndSession(inst)
	_ = inst.Close()
	xraydialer.ForgetGeoLists()
	return nil
}

func BenchmarkCheckXray(b *testing.B) {
	xrayLog.RegisterHandler(discardXrayLog{})
	benchmarkCheck(b, checkXray)
}

type discardXrayLog struct{}

func (discardXrayLog) Handle(xrayLog.Message) {}
