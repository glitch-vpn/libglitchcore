//go:build !service

package core

const buildModeService = false

func runServiceMain() {}

func publishOwnTrafficInvalidation() {}
