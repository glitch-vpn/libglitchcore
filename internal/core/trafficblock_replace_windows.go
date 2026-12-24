//go:build windows

package core

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// layReplaceHold puts the hold's filters in effect. A test replaces it and must
// not open the filtering engine.
var layReplaceHold = layReplaceHoldWFP

// layReplaceHoldWFP needs no automatic start, unlike the switch: BFE disables
// only the persistent filters of a service that has none.
func layReplaceHoldWFP(local bool) (replaceHoldFilters, error) {
	sid, err := currentServiceSID()
	if err != nil {
		return replaceHoldFilters{}, err
	}
	_ = keepTunnelAddressInside()
	spec := trafficBlockSpec(sid, local)
	lift, err := layDynamicFilters(betweenSessionsFilters(spec))
	return replaceHoldFilters{tunnel: spec.TunLUID, lift: lift}, err
}

// filterSession is a WFP session that filters are added to. What is added in a
// transaction takes effect as it commits, whole, and nothing of one that fails.
type filterSession interface {
	transaction(fn func() error) error
	addSublayer() error
	addFilter(filter outsideTunnelFilter, flags uint32) error
	close()
}

// openFilterSession opens a session with the FWPM_SESSION0 flags given.
var openFilterSession = func(flags uint32) (filterSession, error) { return openWFPFilterSession(flags) }

// layDynamicFilters puts the filters in effect all together or not at all, in a
// session that takes them with it: when lift closes it, and when the process
// ends in any way.
func layDynamicFilters(filters []outsideTunnelFilter) (lift func(), err error) {
	session, err := openFilterSession(fwpmSessionFlagDynamic)
	if err != nil {
		return nil, err
	}
	err = session.transaction(func() error {
		if err := session.addSublayer(); err != nil {
			return err
		}
		for _, filter := range filters {
			if err := session.addFilter(filter, dynamicFilterFlags(filter)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		session.close()
		return nil, err
	}
	return session.close, nil
}

func dynamicFilterFlags(filter outsideTunnelFilter) uint32 {
	if filter.Hard {
		return fwpmFilterFlagClearActionRight
	}
	return 0
}

// wfpFilterSession adds its filters under a sublayer of its own.
type wfpFilterSession struct {
	engine   windows.Handle
	sublayer windows.GUID
	name     *uint16
	users    map[string]*userSD
	pin      runtime.Pinner
}

func openWFPFilterSession(flags uint32) (*wfpFilterSession, error) {
	const display = "GlitchVpnCore hold between sessions"
	name, err := windows.UTF16PtrFromString(display)
	if err != nil {
		return nil, err
	}
	sublayer, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	engine, err := openTrafficBlockWFP(display, flags)
	if err != nil {
		return nil, err
	}
	return &wfpFilterSession{engine: engine, sublayer: sublayer, name: name, users: map[string]*userSD{}}, nil
}

func (s *wfpFilterSession) transaction(fn func() error) error { return wfpTxn(s.engine, fn) }

func (s *wfpFilterSession) addSublayer() error {
	layer := &fwpmSubLayer{SubLayerKey: s.sublayer, DisplayData: fwpmDisplayData{Name: s.name}, Weight: wfpBlockSubLayerWeight}
	result, _, _ := procFwpmSubLayerAdd.Call(uintptr(s.engine), uintptr(unsafe.Pointer(layer)), 0)
	runtime.KeepAlive(layer)
	return fwpmError("FwpmSubLayerAdd0", result)
}

// addFilter leaves the key empty: BFE makes one.
func (s *wfpFilterSession) addFilter(filter outsideTunnelFilter, flags uint32) error {
	return addTrafficBlockFilter(s.engine, windows.GUID{}, s.sublayer, filter, flags, s.users, &s.pin)
}

func (s *wfpFilterSession) close() {
	procFwpmEngineClose.Call(uintptr(s.engine))
	s.pin.Unpin()
}
