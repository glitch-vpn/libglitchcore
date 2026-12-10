//go:build !windows

package core

import "errors"

const trafficBlockSupported = false

func noteTrafficBlockTunnel() error { return nil }

func refreshTrafficBlockHotspot(bool) {}

func commitTrafficBlock(bool, bool) error {
	return errors.New("the traffic block is a Windows facility")
}

func replayTrafficBlockFromObservation() bool { return false }
