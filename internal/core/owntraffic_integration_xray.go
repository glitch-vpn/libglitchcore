//go:build integration && !no_xray

package core

import "github.com/glitch-vpn/libglitchcore/internal/xraydialer"

func enableXrayManagedSocketsForIntegrationTest() func() {
	return xraydialer.EnableManagedSocketsForTest()
}
