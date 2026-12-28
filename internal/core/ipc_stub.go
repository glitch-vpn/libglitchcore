//go:build !windows || service

package core

import (
	"context"
	"net"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func ensureServiceIPC() {}

// Engine IPC forwarders - no-ops off Windows and in the service (useServiceIPC
// is false there); they exist only to satisfy the shared engineStart references.
func serviceEngineStart(id string, req EngineStartRequest) error { return nil }

func serviceSessionChange(id string, request EngineStartRequest) (int32, error) { return 0, nil }

func serviceEngineStop(id string) error { return nil }

func serviceActiveEngineID() (string, bool, error) { return "", false, nil }

func serviceEngineStatus(id string) (bool, error) { return false, nil }

func serviceSetVerbosity(level int) error { return nil }

func serviceSetConnInspector(enabled bool) (uint64, error) { return 0, nil }

func serviceSetMemoryLimit(bytes int64) error { return nil }

func serviceListenStats(interval time.Duration) error { return nil }

func serviceStopStats() error { return nil }

func serviceReplaySession() error { return nil }

func servicePrepareHotspot() (int32, error) { return 0, nil }

func serviceSetHotspotSharing(request string) (int32, error) { return 0, nil }

func serviceSetTrafficBlock(request string) (int32, error) { return 0, nil }

func serviceReplayTrafficBlock() error { return nil }

func openServiceLinkRelay(linkrelay.Request, *pinger.Admission) (linkrelay.Info, bool, error) {
	return linkrelay.Info{}, false, nil
}

func closeServiceLinkRelay(id string) bool { return false }

func serviceFetchPass(fetchPassTarget) (func(context.Context) (net.Conn, error), error) {
	return nil, owntraffic.Unsupported
}
