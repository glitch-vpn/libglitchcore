//go:build !no_xray

package core

import (
	"testing"

	xrayCore "github.com/xtls/xray-core/core"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

func init() { testLaunches["xray"] = (*CoreController).launchXray }

func xrayRunOf(x *CoreController) *xrayRun { return x.current.Load().run.(*xrayRun) }

// newTestXrayRun is the run of a session with no sockets to follow.
func newTestXrayRun(t *testing.T, config *xrayCore.Config, exitTags []string) *xrayRun {
	t.Helper()
	sockets, err := xraydialer.BindSessionSockets(&xrayCore.Config{}, &xrayconfig.BuildResult{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	run, err := newXrayRun(t.Context(), &engineSession{}, config, sockets, exitTags)
	if err != nil {
		t.Fatal(err)
	}
	return run
}
