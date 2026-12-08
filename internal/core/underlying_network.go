package core

import (
	"log"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// Transport and notice codes are the Android JNI contract. The plugin's
// UnderlyingTransport and UnderlyingNotice use the same values. A transport
// outside this set logs no name, so the line cannot carry a caller-supplied
// string.
const (
	UnderlyingTransportNone     = 0
	UnderlyingTransportWifi     = 1
	UnderlyingTransportMobile   = 2
	UnderlyingTransportEthernet = 3
)

const (
	UnderlyingNoticeChange    = 0
	UnderlyingNoticeDeferred  = 1
	UnderlyingNoticeCancelled = 2
)

// NoteUnderlyingNetwork logs the network beneath the tunnel and, for a change
// with reset set, asks the session to reset its server connections. The Android
// JNI export is the caller, so the log waits with the other FFI callbacks.
// networkID is the platform's id; 0 omits it. A deferred or cancelled notice
// never resets, and a lost network does not either.
func NoteUnderlyingNetwork(transport int, networkID int64, notice int, reset bool) {
	runFFICall(func() int {
		noteUnderlyingNetwork(transport, networkID, notice, reset)
		return 0
	})
}

func noteUnderlyingNetwork(transport int, networkID int64, notice int, reset bool) {
	switch notice {
	case UnderlyingNoticeChange:
		if name, ok := underlyingTransportName(transport); ok {
			log.Printf("[liveness] network beneath the tunnel: %s", name)
		}
		if networkID != 0 {
			logfmt.Debugf("[liveness] network id %d", networkID)
		}
		if reset && transport != UnderlyingTransportNone {
			EngineResetConnections()
		}
	case UnderlyingNoticeDeferred:
		logResetTrace("deferred reset", networkID)
	case UnderlyingNoticeCancelled:
		logResetTrace("cancelled reset", networkID)
	}
}

func underlyingTransportName(transport int) (string, bool) {
	switch transport {
	case UnderlyingTransportNone:
		return "none", true
	case UnderlyingTransportWifi:
		return "Wi-Fi", true
	case UnderlyingTransportMobile:
		return "mobile data", true
	case UnderlyingTransportEthernet:
		return "Ethernet", true
	default:
		return "", false
	}
}

func logResetTrace(what string, networkID int64) {
	if networkID != 0 {
		logfmt.Debugf("[liveness] %s, network id %d", what, networkID)
		return
	}
	logfmt.Debugf("[liveness] %s", what)
}
