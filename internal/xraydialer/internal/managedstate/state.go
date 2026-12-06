package managedstate

import (
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

var (
	SocketSetupBudget     = owntraffic.SetupBudget
	ChromeQUICIdleTimeout = 30 * time.Second
)
