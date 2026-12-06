package testsupport

import (
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/internal/activation"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/internal/managedstate"
)

// EnableManagedSockets assumes the dialer was installed before any xray dials.
// Test scopes must run serially and restore in reverse order.
func EnableManagedSockets() func() {
	previous := activation.Enabled.Swap(true)
	return sync.OnceFunc(func() { activation.Enabled.Store(previous) })
}

func SetSocketSetupBudget(budget time.Duration) func() {
	previous := managedstate.SocketSetupBudget
	managedstate.SocketSetupBudget = budget
	return func() { managedstate.SocketSetupBudget = previous }
}

func SetChromeQUICIdleTimeout(timeout time.Duration) func() {
	previous := managedstate.ChromeQUICIdleTimeout
	managedstate.ChromeQUICIdleTimeout = timeout
	return func() { managedstate.ChromeQUICIdleTimeout = previous }
}
