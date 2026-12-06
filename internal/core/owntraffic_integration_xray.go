//go:build integration && !no_xray

package core

import (
	"context"

	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

func enableXrayManagedSocketsForIntegrationTest(lifetime context.Context) {
	xraydialer.EnableManagedSockets(lifetime)
}
