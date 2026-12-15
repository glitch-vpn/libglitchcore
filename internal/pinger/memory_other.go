//go:build !windows && !linux

package pinger

func physicalMemoryBytes() (uint64, uint64, bool, bool) { return 0, 0, false, false }
