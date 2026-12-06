//go:build integration && !no_xray

package core

import (
	"sync"

	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
)

func enableXrayManagedSocketsForIntegrationTest() func() {
	xraydialer.EnableManagedSockets()
	return sync.OnceFunc(xraydialer.DisableManagedSockets)
}
