package core

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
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

// statusPort is the Dart port events are posted to, 0 for none. statusPortMu
// keeps it and the sink one registration.
var (
	statusPortMu sync.Mutex
	statusPort   int64
)

// RegisterStatusPort points the core's events at a Dart port, and at none with
// 0. post says false of a port whose isolate is gone.
func RegisterStatusPort(port int64, post func(port int64, code int32, message string) bool) {
	statusPortMu.Lock()
	defer statusPortMu.Unlock()
	statusPort = port
	if port == 0 {
		SetStatusSink(nil)
		return
	}
	SetStatusSink(func(code int32, message string) {
		// An event on its way to a port replaced meanwhile goes to the new one.
		for port := currentStatusPort(); port != 0 && !post(port, code, message); port = currentStatusPort() {
			retireStatusPort(port)
		}
	})
}

func currentStatusPort() int64 {
	statusPortMu.Lock()
	defer statusPortMu.Unlock()
	return statusPort
}

// retireStatusPort drops the registration of a dead port, unless another took
// its place.
func retireStatusPort(port int64) {
	statusPortMu.Lock()
	defer statusPortMu.Unlock()
	if statusPort == port {
		statusPort = 0
		SetStatusSink(nil)
	}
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
	go x.replayToClient()
}

// replayToClient replays the session of this process or, on a Windows client
// with none, the service's.
func (x *CoreController) replayToClient() {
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
}

var initializeMu sync.Mutex

// Initialize makes the process's one controller. Isolates can ask for it at
// the same time.
func Initialize() {
	initializeMu.Lock()
	defer initializeMu.Unlock()
	if globalController.Load() != nil {
		return
	}
	maybeStartPprof() // no-op unless GLITCH_PPROF_ADDR is set
	platformInit("")
	// The payload carries its own ts.
	log.SetFlags(0)
	log.SetOutput(sinkWriter{})
	registerCoreLogHandler()
	globalController.Store(&CoreController{})
	if useServiceIPC {
		// Its first subscription asks this controller for a replay.
		ensureServiceIPC()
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

// EngineStopSession stops whatever starts or runs while platformSession is the
// name of the start accepted last. Refused, it touches and says nothing.
func EngineStopSession(platformSession int64) int32 {
	x := globalController.Load()
	if x == nil {
		return ResultError
	}
	return runFFICall(func() int32 {
		return x.stopPlatformSession(platformSession)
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
// Dart isolate: "rx,tx,link" while an engine runs, "starting" while a start has
// not returned, "" when there is neither. link is up or down as the stats
// event's linkUp says, and empty while nothing conclusive was observed.
func EngineTrafficLine() string {
	x := globalController.Load()
	if x == nil {
		return ""
	}
	// Before the session: a start that ends in between has made it current.
	starting := x.starts.underWay()
	s := x.current.Load()
	if s == nil {
		if starting {
			return "starting"
		}
		return ""
	}
	rx, tx := s.traffic()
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
