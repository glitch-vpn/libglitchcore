package core

import (
	"errors"
	"runtime"
)

var useServiceIPC = runtime.GOOS == "windows" && !buildModeService

// errServiceUnavailable marks a command the service did not get or whose
// answer did not arrive. A refusal by the service does not carry it.
var errServiceUnavailable = errors.New("the service is unavailable")
