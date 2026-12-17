//go:build !windows

package core

func trafficBlockUsesPhysicalDNS() bool { return false }

func tunnelStands() bool { return false }
