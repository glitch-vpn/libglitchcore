//go:build !windows

package core

func systemResolverIsTunneled() bool { return false }
