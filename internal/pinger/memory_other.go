//go:build !windows && !linux

package pinger

func availableMemoryBytes() (uint64, bool) { return 0, false }
