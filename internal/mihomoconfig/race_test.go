//go:build race && !no_mihomo

package mihomoconfig

import "testing"

// The goroutines of one amneziawg-go device draw the headers and the padding of
// their packets from one random number generator that no lock guards. The core
// cannot synchronise them, so a test that raises such a device skips here. The
// skip is for the test run only.
func skipWhereAmneziaWGRaces(t *testing.T) {
	t.Helper()
	t.Skip("amneziawg-go's goroutines share a random number generator unsynchronised")
}

// mihomo's Hysteria2 server starts in a goroutine that writes the listener its
// Close reads, with no lock between them. The server is the test's own, never
// the core's, so a test that closes one skips here. The skip is for the test
// run only.
func skipWhereHysteria2ServerRaces(t *testing.T) {
	t.Helper()
	t.Skip("mihomo's Hysteria2 server closes unsynchronised with its start")
}
