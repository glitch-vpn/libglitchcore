//go:build integration && !no_xray

package core

import "github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"

func enableXrayManagedSocketsForIntegrationTest() func() {
	return testsupport.EnableManagedSockets()
}
