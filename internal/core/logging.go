package core

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/conninspect"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// connInspectEnabled gates the inspector: off = xray access-log lines are
// dropped as per-connection noise; on = each becomes a ConnEvent instead.
var connInspectEnabled recordingSwitch

// recordingSwitch numbers the inspector's recordings, by an odd number while it
// is on. The number grows as the inspector is turned on or off and as a session
// ends, and an event is delivered only under the number its connection was
// matched under.
type recordingSwitch struct {
	number atomic.Uint64
	start  atomic.Pointer[time.Time]
}

func (r *recordingSwitch) Load() bool { return r.number.Load()%2 == 1 }

// Store turns the inspector on or off. A repeat goes on with the recording.
func (r *recordingSwitch) Store(on bool) {
	for {
		number := r.number.Load()
		if (number%2 == 1) == on {
			return
		}
		if on {
			now := time.Now()
			r.start.Store(&now)
		}
		if r.number.CompareAndSwap(number, number+1) {
			return
		}
	}
}

// recording is the number of the one under way, 0 for none.
func (r *recordingSwitch) recording() uint64 {
	if number := r.number.Load(); number%2 == 1 {
		return number
	}
	return 0
}

func (r *recordingSwitch) sessionEnded() { r.number.Add(2) }

// began is when the inspector was last turned on.
func (r *recordingSwitch) began() time.Time {
	if start := r.start.Load(); start != nil {
		return *start
	}
	return time.Time{}
}

// applyConnInspector forwards to the service in Windows library mode - the
// engines (and thus their access log / tracker) run there. What the service had
// already sent is refused from before it is told to stop, and until it has
// named the new recording.
func applyConnInspector(enabled bool) {
	if !enabled {
		connInspectEnabled.Store(false)
	}
	if useServiceIPC {
		if recording, err := serviceSetConnInspector(enabled); err != nil {
			logfmt.Warnf("[IPC] set conn inspector failed: %v", err)
		} else {
			serviceRecording.Store(recording)
		}
	}
	if enabled {
		connInspectEnabled.Store(true)
	}
}

func (x *CoreController) emitConn(rec conninspect.Record) {
	if x != nil {
		sendConn(rec, connInspectEnabled.recording(), false)
	}
}

// queueConn records a connection of the session, matched under recording,
// without waiting for the listener: it is called where the connection's own
// traffic waits.
func (s *engineSession) queueConn(rec conninspect.Record, recording uint64) {
	if !s.over.Load() {
		sendConn(rec, recording, true)
	}
}

func sendConn(rec conninspect.Record, recording uint64, enqueue bool) {
	if recording == 0 {
		return
	}
	rec.Recording = recording
	if js := rec.JSON(); js != "" {
		deliverEvent(statusEvent{code: ConnEvent, message: js, recording: recording}, enqueue)
	}
}

// serviceRecording is the service's number for the recording this process last
// asked it for; the service counts its own.
var serviceRecording atomic.Uint64

// relayedConnRecording is the number a connection relayed from the service goes
// on under in this process, 0 for one that belongs to no recording it asked for.
func relayedConnRecording(payload string) uint64 {
	recording := connInspectEnabled.recording()
	if number, ok := recordingOf(payload); !ok || number < serviceRecording.Load() {
		return 0
	}
	return recording
}

// recordingOf reads the number out of a ConnEvent's payload; a service from
// before the numbers sends none.
func recordingOf(payload string) (number uint64, ok bool) {
	var record struct {
		Recording uint64 `json:"recording"`
	}
	err := json.Unmarshal([]byte(payload), &record)
	return record.Recording, err == nil
}

// stdoutMirror copies every line to stdout off the caller's goroutine: engines
// log from their own loops (mihomo's subscriber, xray's, tun2socks's), and a
// stdout nobody drains, a full pipe on Linux, must not stall them. A line that
// finds the queue full is dropped from stdout; the status port still gets it.
var stdoutMirror = newLineMirror(256)

// lineMirror writes to os.Stdout as it is when a line is written.
type lineMirror struct {
	lines   chan string
	once    sync.Once
	pending atomic.Int64
}

func newLineMirror(queued int) *lineMirror {
	return &lineMirror{lines: make(chan string, queued)}
}

func (m *lineMirror) write(line string) {
	m.once.Do(func() {
		go func() {
			for l := range m.lines {
				_, _ = io.WriteString(os.Stdout, l+"\n")
				m.pending.Add(-1)
			}
		}()
	})
	m.pending.Add(1)
	select {
	case m.lines <- line:
	default:
		m.pending.Add(-1)
	}
}

// idle reports that no queued line is left to write or being written.
func (m *lineMirror) idle() bool { return m.pending.Load() == 0 }

func logEnabled(level logfmt.Level) bool {
	return logfmt.Passes(atomic.LoadInt32(&statusVerbosity), level)
}

// emitLog is the one sink for every engine's lines and the core's own: the
// level is the one its writer reported, and it alone decides the verbosity
// gate and LogEvent versus LogError. The text is scrubbed before the payload
// is built: a redaction inside JSON could cut an escape in half.
func emitLog(level logfmt.Level, component, message string) {
	if !logEnabled(level) || strings.TrimSpace(message) == "" {
		return
	}
	line := logfmt.BuildJSON(level, logfmt.Scrub(component), logfmt.Scrub(message))
	stdoutMirror.write(line)
	ctl := globalController.Load()
	if ctl == nil {
		return
	}
	code := int32(LogEvent)
	if level.IsError() {
		code = LogError
	}
	ctl.emitStatus(code, line)
}

// relayedLogPasses holds a log line relayed from the service to this
// process's own gate: the service's verbosity is whatever its last client set.
func relayedLogPasses(code int32, payload string) bool {
	if code != LogEvent && code != LogError {
		return true
	}
	var line struct {
		Level logfmt.Level `json:"level"`
	}
	if err := json.Unmarshal([]byte(payload), &line); err != nil {
		return false
	}
	return logEnabled(line.Level)
}

// emitLogf formats only once the line has passed the gate: engines call it on
// paths where a dropped line must cost nothing.
func emitLogf(level logfmt.Level, component, format string, args ...any) {
	if !logEnabled(level) {
		return
	}
	emitLog(level, component, fmt.Sprintf(format, args...))
}

// sinkWriter is the standard log package's output: the core's own lines
// (logfmt.Warnf and logfmt.Errorf carry their level) and whatever a dependency
// writes there.
type sinkWriter struct{}

func (sinkWriter) Write(p []byte) (n int, err error) {
	raw := strings.TrimRight(string(p), "\n")
	if len(raw) == 0 {
		return len(p), nil
	}
	level, component, msg := logfmt.SplitLine(raw)
	emitLog(level, component, msg)
	return len(p), nil
}
