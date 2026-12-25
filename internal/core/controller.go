package core

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// Loaded from engine log goroutines while Initialize and tests store another.
var globalController atomic.Pointer[CoreController]

// statusVerbosity is the master log gate (FFI stream + stdout + every engine's
// own logger). Default -1 is silent everywhere, not even stdout.
//
//	-1 OFF (default) | 0 errors | 1 info+warn | 2 all
var statusVerbosity int32 = -1

var statusCallbackRegistered atomic.Bool

// inFFICall: while an FFI export runs, callbacks must be deferred (deferredStatus),
// never invoked synchronously - re-entry from a leaf FFI call.
var inFFICall atomic.Int64

const (
	defaultTunMTU           = 1420
	minTunMTU               = 1200
	maxTunMTU               = 16000
	defaultTunUDPTimeoutSec = 30
)

const (
	xrayAsset       = "xray.location.asset"
	xrayCert        = "xray.location.cert"
	xrayXudpBaseKey = "xray.xudp.basekey"
)

const (
	glitchCoreResultError   = 1
	glitchCoreResultSuccess = 0
	// The service did not get the request, or its answer did not arrive.
	glitchCoreResultServiceUnavailable = 2
	// A start with sessionSwapOption that the tunnel cannot stand through, with
	// nothing touched.
	glitchCoreResultReplace = 3
)

// Status event codes. Engine id rides in the message payload.
const (
	StatsEvent = 300
	StatsError = 301
	// JSON serverinfo.Selection; re-emitted on change and on client reattach.
	ServerEvent = 302
	// JSON externalIPState: the addresses observed through the tunnel.
	IPEvent         = 303
	OwnTrafficEvent = 304
	PingResultEvent = 305
	LogEvent        = 400
	LogError        = 401
	ConnEvent       = 402

	EngineConnecting             = 500
	EngineConnected              = 501
	EngineError                  = 502
	EngineDisconnecting          = 503
	EngineDisconnected           = 504
	EngineAlreadyRunning         = 505
	EngineConflictOtherCore      = 506
	EngineStopRejectedNotRunning = 507

	// The client subscribed again to a service it had been subscribed to: the
	// service may have restarted and lost what was set on it. Text
	// "[service] Reattached".
	ServiceReattached = 508
	// The service process the client used has ended or been replaced. Text
	// "[service] Gone".
	ServiceGone = 509
	// JSON sessionSwapEvent: the steps of a change of session under a standing
	// tunnel.
	SessionSwapEvent = 510
	// SessionSnapshotEvent closes the authoritative replay, even when no session
	// runs, and follows every Connected.
	SessionSnapshotEvent = 511

	// JSON hotspotSharingEvent: what the shared connection of a Windows
	// hotspot is, and whether its clients are blocked.
	HotspotSharingEvent = 600

	// JSON trafficBlockEvent: the PC-wide block. Replayed on attach. error
	// is set when a change or the service's start could not apply it.
	// awaitingKeep is the seconds left while a turn-on waits to be kept,
	// and trial is the id a keep must name. notKept is set once when that
	// turn-on was put back, and stays until a subscribed client is sent it.
	TrafficBlockEvent = 601
)

// CoreController runs one session at a time (current). The tunnel's fields are
// typed by packages a build may exclude, so they come embedded.
type CoreController struct {
	// coreMutex is held for the body of each start, change and stop.
	// A change releases it while Android checks the prepared tunnel.
	coreMutex sync.Mutex
	// pendingChange owns the prepared engine while Android checks the TUN with coreMutex released.
	pendingChange *engineSession
	// current is the session whose engine is up, nil for none; written under
	// coreMutex.
	current atomic.Pointer[engineSession]
	// preparing is the session whose servers a start or a change looks for. A stop
	// does not wait for that.
	preparing atomic.Pointer[engineSession]
	starts  engineStarts
	// sessionGen invalidates a start that raced a stop: the stop bumps it, and
	// the start's tail ends the session it made.
	sessionGen atomic.Int64
	// Closed once the tunnel stopped last has closed its device; nil before any
	// was. Guarded by coreMutex.
	tunClosed chan struct{}
	// turn puts in order what a client hears of sessions: a start's Connected, a
	// change's steps, a stop, a replay. It is held across their events, so a sink
	// that calls back into the core for one of these would wait for itself. Taken
	// after coreMutex and before statsMu and mihomoConfigMu.
	turn sync.Mutex
	// platformSession is the platform's own name for the session of the start
	// accepted last, 0 when it gave none. The names only grow. Guarded by turn.
	platformSession int64
	// change is the change of session under way; guarded by turn.
	change          *sessionChange
	swapInstance    string
	swapRevision    uint64
	snapshotPending bool
	lastSwap        *sessionSwapEvent
	// stopping counts the stops between their Disconnecting and their end;
	// stoppingLabel names the engine of the last.
	stopping      int
	stoppingLabel string
	// losingTunnel: a session is being ended by the loss of its tunnel, and
	// its error is still to come. Guarded by turn.
	losingTunnel bool

	statsMu     sync.Mutex
	statsTicker *time.Ticker
	statsQuit   chan struct{}
	statsDone   chan struct{}
	// statsTransMu serializes whole start/stop transitions; statsMu still
	// guards the fields and is what the loop itself takes.
	statsTransMu sync.Mutex

	// Last TrafficBlockEvent. Not session state: a disconnect does not clear it.
	trafficBlockJSON atomic.Value

	// The order that moves a hotspot's shared connection with the tunnel;
	// nil until a client asks for it.
	hotspot atomic.Pointer[hotspotSharing]
	// The tunnel's phase as the engine's events last said it, kept whether or
	// not a hotspot asked yet, so an order created later starts from it; and
	// whether the session runs in proxy mode.
	enginePhase  atomic.Int32
	proxySession atomic.Bool

	bridgeState
	tunnelState
}

func normalizedVersion(v string) string {
	t := strings.TrimSpace(v)
	if t == "" {
		return "unknown"
	}
	return t
}

func (x *CoreController) emitStatus(code int32, message string) {
	x.sendStatus(code, message, false)
}

func (x *CoreController) sendStatus(code int32, message string, enqueue bool) {
	if phase, ok := tunnelPhaseOf(code); ok {
		x.enginePhase.Store(int32(phase))
	}
	if sharing := x.hotspot.Load(); sharing != nil {
		sharing.notify(code)
	}
	if code == StatsError {
		message = logfmt.Scrub(message)
	}
	deliverStatus(code, message, enqueue)
}

func (x *CoreController) emitEngineError(label, reason string, err error) {
	x.emitStatus(EngineError, fmt.Sprintf("[%s] %s: %s", label, reason, logfmt.Scrub(err.Error())))
}

func postStatus(code int32, message string) {
	deliverStatus(code, message, false)
}

func deliverStatus(code int32, message string, enqueue bool) {
	deliverEvent(statusEvent{code: code, message: message}, enqueue)
}

func deliverEvent(ev statusEvent, enqueue bool) {
	if ev.callback = registeredSink(); ev.callback == nil {
		return
	}
	// Dart rejects invalid UTF-8 just like a dead port. A NUL would end
	// the C string early, hiding the rest of the event.
	ev.message = strings.ToValidUTF8(ev.message, "\uFFFD")
	ev.message = strings.ReplaceAll(ev.message, "\x00", "\uFFFD")
	if deferredStatus.offer(ev, enqueue || inFFICall.Load() != 0 || ev.code == OwnTrafficEvent || ev.code == PingResultEvent) {
		return
	}
	ev.callback(ev.code, ev.message)
}

func setEnvVar(key, value string) {
	if err := os.Setenv(key, value); err != nil {
		logfmt.Errorf("[core][env] error setting env %s: %v", key, err)
	}
}

func applyStatusVerbosity(level int) {
	// -1 = OFF (nothing anywhere) is a valid level, not clamped to 0.
	if level < -1 {
		level = -1
	} else if level > 2 {
		level = 2
	}
	if useServiceIPC {
		if err := serviceSetVerbosity(level); err != nil {
			logfmt.Warnf("[IPC] set verbosity failed: %v", err)
		}
	}
	atomic.StoreInt32(&statusVerbosity, int32(level))
}

var tunConfigMu sync.Mutex

func validTunMTU(mtu int) bool { return mtu >= minTunMTU && mtu <= maxTunMTU }

func validTunUDPTimeout(seconds int) bool { return seconds >= 5 && seconds <= 300 }

func applyTun2SocksConfig(mtu int, udpTimeoutSec int) {
	tunConfigMu.Lock()
	defer tunConfigMu.Unlock()
	if validTunMTU(mtu) {
		_ = os.Setenv("GLITCH_TUN2SOCKS_MTU", strconv.Itoa(mtu))
	}
	if validTunUDPTimeout(udpTimeoutSec) {
		_ = os.Setenv("GLITCH_TUN2SOCKS_UDP_TIMEOUT_SEC", strconv.Itoa(udpTimeoutSec))
	}
}

func currentTun2SocksConfig() (int, int) {
	tunConfigMu.Lock()
	defer tunConfigMu.Unlock()
	mtu := defaultTunMTU
	if s := os.Getenv("GLITCH_TUN2SOCKS_MTU"); s != "" {
		if v, err := strconv.Atoi(s); err == nil && validTunMTU(v) {
			mtu = v
		}
	}

	udpTimeoutSec := defaultTunUDPTimeoutSec
	if s := os.Getenv("GLITCH_TUN2SOCKS_UDP_TIMEOUT_SEC"); s != "" {
		if v, err := strconv.Atoi(s); err == nil && validTunUDPTimeout(v) {
			udpTimeoutSec = v
		}
	}

	return mtu, udpTimeoutSec
}
