package core

import (
	"os"
	"testing"
)

// Windows client builds default useServiceIPC to true, so an engine or stats
// call from a test binary would reach the user's live GlitchVpnCore service. A
// start would end the connections of the computer the tests run on.
func TestMain(m *testing.M) {
	SetServiceIPC(false)
	endOlderConnections = func() (func(), error) { return nil, nil }
	os.Exit(m.Run())
}
