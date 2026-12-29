//go:build !windows

package core

func endOlderConnectionsOfSystem() (lift func(), err error) { return nil, nil }
