//go:build !service && windows

package core

func ensureTrafficBlockService() error { return nil }
