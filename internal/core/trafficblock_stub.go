//go:build !windows

package core

import (
	"errors"
	"time"
)

const trafficBlockSupported = false

func noteTrafficBlockTunnel() error { return nil }

func refreshTrafficBlockHotspot(bool) {}

func commitTrafficBlock(trafficBlockRequest) error {
	return errors.New("the traffic block is a Windows facility")
}

func trafficBlockAwaitingSeconds(time.Time) int { return 0 }

func trafficBlockAwaiting(time.Time) (int, uint64) { return 0, 0 }

func replayTrafficBlockFromObservation() bool { return false }
