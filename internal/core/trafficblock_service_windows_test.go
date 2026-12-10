//go:build windows

package core

import "testing"

// BFE is on every Windows this core runs on, and SERVICE_QUERY_CONFIG needs
// no elevation. A byte-backed QUERY_SERVICE_CONFIG faults here.
func TestServiceConfigQueryIsAligned(t *testing.T) {
	automatic, err := serviceStartIsAutomatic("BFE")
	if err != nil {
		t.Fatal(err)
	}
	if !automatic {
		t.Fatal("BFE is not set to start automatically")
	}
}
