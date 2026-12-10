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

func TestBlockAllWeightIsTheLowByte(t *testing.T) {
	if !filterWeightIsBlockAll(fwpUint8Type, 0) || !filterWeightIsBlockAll(fwpUint8Type, 0x0100000000000000) {
		t.Fatal("a zero low byte was not a block-all weight")
	}
	if filterWeightIsBlockAll(fwpUint8Type, 1) || filterWeightIsBlockAll(fwpUint8Type, 0x101) {
		t.Fatal("a nonzero low byte counted as a block-all")
	}
	if filterWeightIsBlockAll(fwpUint64Type, 0) {
		t.Fatal("a pointer weight counted as a block-all")
	}
}
