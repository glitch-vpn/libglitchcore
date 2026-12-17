package core

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkcheck"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

const (
	ResultSuccess            = glitchCoreResultSuccess
	ResultError              = glitchCoreResultError
	ResultServiceUnavailable = glitchCoreResultServiceUnavailable
	ResultReplace            = glitchCoreResultReplace
)

// Set by the root package from -ldflags -X main.built* (link target stays main).
var (
	builtXrayCoreVersion = "unknown"
	builtMihomoVersion   = "unknown"
	builtCoreVersion     = "unknown"
)

func SetBuiltVersions(core, xray, mihomo string) {
	if core != "" {
		builtCoreVersion = core
	}
	if xray != "" {
		builtXrayCoreVersion = xray
	}
	if mihomo != "" {
		builtMihomoVersion = mihomo
	}
}

// Filled by each engine's build-tagged init() - only linked engines appear.
var engineVersionGetters = map[string]func() string{}

func registerEngineVersion(key string, get func() string) { engineVersionGetters[key] = get }

func engineVersions() map[string]string {
	m := make(map[string]string, len(engineVersionGetters)+1)
	m["core"] = normalizedVersion(builtCoreVersion)
	for k, get := range engineVersionGetters {
		m[k] = normalizedVersion(get())
	}
	return m
}

func VersionsJSON() string {
	data, err := json.Marshal(engineVersions())
	if err != nil {
		return "{}"
	}
	return string(data)
}

func Capabilities() string { return coreCapabilities() }

func CheckLinks(request []byte) string {
	return runFFICall(func() string { return linkcheck.JSON(request) })
}

func SetStatusSink(fn func(code int32, message string)) {
	setStatusSink(fn)
	if fn == nil {
		return
	}
	// A fresh isolate over a live tunnel (hot restart, app relaunch) restores
	// its session view without a connect() round-trip. Deferred: the sink is
	// registered inside a leaf FFI call.
	x := globalController.Load()
	if x == nil {
		return
	}
	go func() {
		local := x.replaySession()
		if !useServiceIPC {
			return
		}
		// The block is the service's even when a proxy session is local, so a
		// local replay does not stand in for it.
		if local {
			if err := serviceReplayTrafficBlock(); err != nil {
				logfmt.Warnf("[IPC] replay traffic block failed: %v", err)
			}
			return
		}
		// The session and its cached state live in the service process;
		// the replay arrives through the event pipe.
		if err := serviceReplaySession(); err != nil {
			logfmt.Warnf("[IPC] replay session failed: %v", err)
		}
	}()
}

func Initialize() {
	if globalController.Load() != nil {
		return
	}
	maybeStartPprof() // no-op unless GLITCH_PPROF_ADDR is set
	if useServiceIPC {
		ensureServiceIPC()
	}
	platformInit("")
	// The payload carries its own ts.
	log.SetFlags(0)
	log.SetOutput(sinkWriter{})
	registerCoreLogHandler()
	globalController.Store(&CoreController{})
}

// OnDartApiInit drops delivery state on hot restart until the new isolate re-registers.
func OnDartApiInit() {
	setStatusSink(nil)
	if x := globalController.Load(); x != nil {
		x.stopStats()
	}
}

func EngineStart(engineID string, req EngineStartRequest) int32 {
	x := globalController.Load()
	if x == nil {
		return ResultError
	}
	return runFFICall(func() int32 {
		return x.engineStart(engineID, req)
	})
}

func EngineStop(engineID string) int32 {
	x := globalController.Load()
	if x == nil {
		return ResultError
	}
	return runFFICall(func() int32 {
		return x.engineStop(engineID)
	})
}

func EngineIsRunning(engineID string) int32 {
	x := globalController.Load()
	if x == nil {
		return ResultError
	}
	return x.engineIsRunning(engineID)
}

func ActiveEngineID() string {
	x := globalController.Load()
	if x == nil {
		return ""
	}
	return x.activeEngineID()
}

func EngineTraffic() (rx, tx uint64, running bool) {
	x := globalController.Load()
	if x == nil {
		return 0, 0, false
	}
	return x.readEngineTraffic()
}

// EngineTrafficLine is what the Android notification reads over JNI, with no
// Dart isolate: "rx,tx,link" while an engine runs, "" otherwise. link is up or
// down as the stats event's linkUp says, and empty while nothing conclusive was
// observed.
func EngineTrafficLine() string {
	x := globalController.Load()
	if x == nil {
		return ""
	}
	s := x.current.Load()
	if s == nil {
		return ""
	}
	rx, tx := s.run.traffic()
	link := ""
	if up, _, known := s.livenessSnapshot(); known {
		link = "down"
		if up {
			link = "up"
		}
	}
	return fmt.Sprintf("%d,%d,%s", rx, tx, link)
}

func EngineResetConnections() {
	if x := globalController.Load(); x != nil {
		x.requestServerConnectionReset()
	}
}

func StartStats(interval time.Duration) int32 {
	x := globalController.Load()
	if x == nil || interval <= 0 {
		return ResultError
	}
	x.startStats(interval)
	return ResultSuccess
}

func StopStats() int32 {
	x := globalController.Load()
	if x == nil {
		return ResultError
	}
	x.stopStats()
	return ResultSuccess
}

func ApplyStatusVerbosity(level int) { applyStatusVerbosity(level) }

func ApplyConnInspector(enabled bool) { applyConnInspector(enabled) }

func SetEnv(key, value string) {
	if ownTrafficV1Enabled && (strings.EqualFold(key, "xray.browser.dialer") || strings.EqualFold(key, "XRAY_BROWSER_DIALER")) {
		return
	}
	setEnvVar(key, value)
}

func ApplyTun2SocksConfig(mtu, udpTimeoutSec int) { applyTun2SocksConfig(mtu, udpTimeoutSec) }

// ApplyMemoryLimit: <=0 = unlimited.
func ApplyMemoryLimit(bytes int64) { applyMemoryLimit(bytes) }

func SetServiceIPC(enabled bool) { useServiceIPC = enabled }

func BuildModeService() bool { return buildModeService }

func RunServiceMain() { runServiceMain() }
