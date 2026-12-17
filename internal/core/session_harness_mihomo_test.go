//go:build !no_mihomo

package core

func init() { testLaunches["mihomo"] = (*CoreController).launchMihomo }
