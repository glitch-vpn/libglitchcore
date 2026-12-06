//go:build !no_mihomo

package linkcheck

import (
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
	_ "github.com/metacubex/mihomo/hub/executor" // Provides config.ParseRawConfig's temporaryUpdateGeneral.
)

func TestMihomoStartParity(t *testing.T) {
	testStartParity(t, "mihomo", buildMihomoStart)
}

func buildMihomoStart(link, fingerprint string) error {
	cfg, err := mihomoconfig.BuildConfig([]string{link}, mihomoconfig.Inbound{MixedPort: 1080},
		mihomoconfig.Options{Fingerprint: strings.TrimSpace(fingerprint)}, routing.Profile{})
	if err != nil {
		return err
	}
	for _, proxy := range cfg.Proxies {
		_ = proxy.Close()
	}
	return nil
}

func BenchmarkCheckMihomo(b *testing.B) {
	benchmarkCheck(b, checkMihomo)
}
