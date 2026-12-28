// Package main is the CGo/FFI shell; all logic lives in internal/core.
package main

/*
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#if defined(_WIN32)
#include <windows.h>
#endif
#include "dart_api_dl.h"

static inline int init_dart_api_dl(void* data) {
    return (int)Dart_InitializeApiDL(data);
}

// Port-based status delivery via Dart_PostCObject_DL.
// When the receiving isolate dies (hot restart), Dart_PostCObject_DL
// returns false instead of crashing - unlike NativeCallable trampolines.
// Post [code, message] to Dart ReceivePort. Returns false if port is dead.
static inline bool post_status_to_port(int64_t port, int32_t code, const char* msg) {
    Dart_CObject c_code;
    c_code.type = Dart_CObject_kInt32;
    c_code.value.as_int32 = code;

    Dart_CObject c_msg;
    c_msg.type = Dart_CObject_kString;
    c_msg.value.as_string = (char*)msg;

    Dart_CObject* elements[2] = {&c_code, &c_msg};

    Dart_CObject c_array;
    c_array.type = Dart_CObject_kArray;
    c_array.value.as_array.length = 2;
    c_array.value.as_array.values = elements;

    return Dart_PostCObject_DL(port, &c_array);
}
*/
import "C"
import (
	"encoding/json"
	"log"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// Injected via -ldflags "-X main.built*"; forwarded to core in init.
var (
	builtXrayCoreVersion = "unknown"
	builtMihomoVersion   = "unknown"
	builtCoreVersion     = "unknown"
)

func init() {
	core.SetBuiltVersions(builtCoreVersion, builtXrayCoreVersion, builtMihomoVersion)
}

//export RegisterStatusPort
func RegisterStatusPort(port C.int64_t) {
	// The status port also carries MeasurePings results (PingResultEvent, 305).
	core.RegisterStatusPort(int64(port), postStatusToPort)
}

// postStatusToPort refuses a port that came before InitDartApiDL took the
// functions: there is nothing to post with yet.
func postStatusToPort(port int64, code int32, message string) bool {
	if !dartApiReady.Load() {
		return false
	}
	cMsg := C.CString(message)
	defer C.free(unsafe.Pointer(cMsg))
	return bool(C.post_status_to_port(C.int64_t(port), C.int32_t(code), cMsg))
}

//export FreeStatusMessage
func FreeStatusMessage(ptr *C.char) {
	C.free(unsafe.Pointer(ptr))
}

//export GetCoreVersions
func GetCoreVersions() *C.char {
	return C.CString(core.VersionsJSON())
}

//export CoreCapabilities
func CoreCapabilities() *C.char {
	// Caller frees via FreeStatusMessage (same contract as GetCoreVersions).
	return C.CString(core.Capabilities())
}

// errorResult is the answer of an export that fails: its error text can quote
// the link it was given, so it passes the scrubber.
func errorResult(err error) *C.char {
	reply, _ := json.Marshal(map[string]string{"error": logfmt.Scrub(err.Error())})
	return C.CString(string(reply))
}

//export MeasurePings
func MeasurePings(cRequestJSON *C.char) *C.char {
	// Caller frees via FreeStatusMessage.
	data, err := core.MeasurePingsJSON([]byte(C.GoString(cRequestJSON)))
	if err != nil {
		return errorResult(err)
	}
	return C.CString(string(data))
}

//export CheckLinks
func CheckLinks(cRequestJSON *C.char) *C.char {
	// Caller frees via FreeStatusMessage.
	return C.CString(core.CheckLinks([]byte(C.GoString(cRequestJSON))))
}

// OpenLinkRelay opens the relay in the calling process, or in the Windows service
// while its traffic block holds this process and no session is up.
//
//export OpenLinkRelay
func OpenLinkRelay(cRequestJSON *C.char) *C.char {
	// Caller frees via FreeStatusMessage.
	request := []byte(C.GoString(cRequestJSON))
	if reply, handled := core.OwnTrafficCommand(request); handled {
		return C.CString(reply)
	}
	var req linkrelay.Request
	if err := json.Unmarshal(request, &req); err != nil {
		return errorResult(err)
	}
	info, err := core.OpenLinkRelay(req)
	if err != nil {
		return errorResult(err)
	}
	data, err := json.Marshal(info)
	if err != nil {
		core.CloseLinkRelay(info.ID)
		return errorResult(err)
	}
	return C.CString(string(data))
}

//export CloseLinkRelay
func CloseLinkRelay(cID *C.char) {
	core.CloseLinkRelay(C.GoString(cID))
}

// OpenFetchPass answers {"port","user","pass"}: a SOCKS5 listener for one TCP
// connection to {"host","port"}, which the Windows service opens outside the
// tunnel while its traffic block stands. "servers" are the DNS servers chosen,
// empty for none, to ask where the machine's own give no address. Off Windows and in the service it
// answers an error.
//
//export OpenFetchPass
func OpenFetchPass(cRequestJSON *C.char) *C.char {
	// Caller frees via FreeStatusMessage.
	data, err := core.OpenFetchPassJSON([]byte(C.GoString(cRequestJSON)))
	if err != nil {
		return errorResult(err)
	}
	return C.CString(string(data))
}

//export EngineStart
func EngineStart(cEngineID *C.char, cRequestJSON *C.char) C.int {
	engineID := C.GoString(cEngineID)
	var req core.EngineStartRequest
	if err := json.Unmarshal([]byte(C.GoString(cRequestJSON)), &req); err != nil {
		logfmt.Errorf("[Engine] start rejected: bad request for %q: %v", engineID, err)
		return C.int(core.ResultError)
	}
	return C.int(core.EngineStart(engineID, req))
}

//export EngineStop
func EngineStop(cEngineID *C.char) C.int {
	return C.int(core.EngineStop(C.GoString(cEngineID)))
}

// EngineStopSession stops whatever starts or runs while platformSession is what
// the start accepted last gave as the opt of that name. It answers 1 and does
// nothing for another name, or with nothing to stop.
//
//export EngineStopSession
func EngineStopSession(platformSession C.int64_t) C.int {
	return C.int(core.EngineStopSession(int64(platformSession)))
}

//export EngineIsRunning
func EngineIsRunning(cEngineID *C.char) C.int {
	return C.int(core.EngineIsRunning(C.GoString(cEngineID)))
}

//export ActiveEngine
func ActiveEngine() *C.char {
	// Empty string when idle. Caller frees via FreeStatusMessage.
	return C.CString(core.ActiveEngineID())
}

//export InitializeController
func InitializeController() {
	core.Initialize()
	core.KeepDesktopAdapter()
}

//export SetStatusVerbosity
func SetStatusVerbosity(level C.int) {
	core.ApplyStatusVerbosity(int(level))
	log.Printf("[LOG] Logs verbosity set to: %d", level)
}

//export SetConnInspector
func SetConnInspector(enabled C.int) {
	core.ApplyConnInspector(enabled != 0)
	log.Printf("[LOG] Connection inspector: %v", enabled != 0)
}

// InitDartApiDL takes the functions of the process's one Dart VM, the same for
// every isolate. Writing them again would race a post that reads them. The
// status port stays: another isolate can be the one that hears the core.
//
//export InitDartApiDL
func InitDartApiDL(data unsafe.Pointer) C.int {
	dartApiMu.Lock()
	defer dartApiMu.Unlock()
	if dartApiReady.Load() {
		return 0
	}
	result := C.init_dart_api_dl(data)
	dartApiReady.Store(result == 0)
	return result
}

var (
	dartApiMu    sync.Mutex
	dartApiReady atomic.Bool
)

//export SetEnvVar
func SetEnvVar(key *C.char, value *C.char) {
	if key == nil {
		return
	}
	goKey := C.GoString(key)
	if value == nil {
		_ = os.Unsetenv(goKey)
		return
	}
	core.SetEnv(goKey, C.GoString(value))
}

//export SetSocksReadyTimeoutSec
func SetSocksReadyTimeoutSec(sec C.int) {
	v := int(sec)
	if v <= 0 || v > 60 {
		return
	}
	_ = os.Setenv("GLITCH_SOCKS_READY_TIMEOUT_SEC", strconv.Itoa(v))
}

//export SetTun2SocksConfig
func SetTun2SocksConfig(mtu C.int, udpTimeoutSec C.int) {
	core.ApplyTun2SocksConfig(int(mtu), int(udpTimeoutSec))
}

//export SetMemoryLimit
func SetMemoryLimit(bytes C.int64_t) {
	core.ApplyMemoryLimit(int64(bytes))
}

//export SetUseServiceIPC
func SetUseServiceIPC(enabled C.int) {
	core.SetServiceIPC(enabled != 0)
}

//export PrepareHotspot
func PrepareHotspot() C.int {
	return C.int(core.PrepareHotspot())
}

//export SetHotspotSharing
func SetHotspotSharing(cRequestJSON *C.char) C.int {
	return C.int(core.SetHotspotSharing(C.GoString(cRequestJSON)))
}

//export SetTrafficBlock
func SetTrafficBlock(cRequestJSON *C.char) C.int {
	return C.int(core.SetTrafficBlock(C.GoString(cRequestJSON)))
}

//export ListenStats
func ListenStats(delayMs C.int) C.int {
	return C.int(core.StartStats(time.Duration(delayMs) * time.Millisecond))
}

//export StopStats
func StopStats() C.int {
	return C.int(core.StopStats())
}

func main() {
	if core.BuildModeService() {
		core.RunServiceMain()
	}
}
