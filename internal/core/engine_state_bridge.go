//go:build !no_xray && with_tun2socks

package core

import (
	"sync/atomic"

	"github.com/xjasonlyu/tun2socks/v2/engine"
)

// bridgeState is what the tun2socks bridge holds, guarded by coreMutex.
type bridgeState struct {
	isTun2socksRunning atomic.Bool
	tun2socksKey       *engine.Key
	// Releases desktopAdapterGate for the bridge's adapter.
	desktopAdapterRelease func()
}
