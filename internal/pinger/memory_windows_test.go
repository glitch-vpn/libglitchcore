package pinger

import "testing"

func TestWindowsPhysicalMemory(t *testing.T) {
	available, total, okAvailable, okTotal := physicalMemoryBytes()
	if !okAvailable || available == 0 {
		t.Fatalf("available physical memory = %d, %t, want a positive reading", available, okAvailable)
	}
	if !okTotal || total == 0 {
		t.Fatalf("total physical memory = %d, %t, want a positive reading", total, okTotal)
	}
	if available > total {
		t.Fatalf("available %d exceeds total %d: the readings are swapped", available, total)
	}
}
