//go:build integration

package core

import "github.com/glitch-vpn/libglitchcore/internal/owntraffic"

// EnableOwnTrafficForIntegrationTest turns on the own-traffic gate for
// integration smoke tests before the capability is enabled for all engines.
func EnableOwnTrafficForIntegrationTest() func() {
	prevEnabled := ownTrafficV1Enabled
	prevPartial := ownTrafficAllowPartialAdapters
	ownTrafficV1Enabled = true
	ownTrafficAllowPartialAdapters = true
	restoreSockets := enableXrayManagedSocketsForIntegrationTest()
	return func() {
		restoreSockets()
		ownTrafficV1Enabled = prevEnabled
		ownTrafficAllowPartialAdapters = prevPartial
		RegisterOwnTrafficBackend(owntraffic.Backend{})
	}
}
