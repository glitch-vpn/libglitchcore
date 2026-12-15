package pinger

import "testing"

func TestWindowsAvailableMemory(t *testing.T) {
	if available, ok := availableMemoryBytes(); !ok || available == 0 {
		t.Fatalf("available physical memory = %d, %t, want a positive reading", available, ok)
	}
}
