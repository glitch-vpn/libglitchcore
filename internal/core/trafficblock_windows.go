//go:build windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 *
 * The transaction and the security descriptor wrapped around a SID are
 * ported from wireguard-windows tunnel/firewall (blocker.go, helpers.go).
 * The service SID is the one helpers.go takes from the process token
 * (S-1-5-80-…). The session is not dynamic. The provider, the sublayer and
 * one filter set are persistent; the other set is boot-time. BFE swaps from
 * the boot-time set to the persistent set in one step when it starts.
 */

package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

const trafficBlockServiceName = "GlitchVpnCore"

// Fixed keys so a later process, including the repair verb, deletes the
// objects an earlier one left. The legacy kind is the first version's keys.
const (
	trafficBlockGUIDLegacy     = 0x77
	trafficBlockGUIDPersistent = 0x10
	trafficBlockGUIDBoot       = 0x11
)

var (
	outsideTunnelProvider = windows.GUID{Data1: 0x6c1c7b00, Data2: 0x0179, Data3: 0x4a6e, Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, 0x77, 0xc3, 0x01}}
	outsideTunnelSublayer = windows.GUID{Data1: 0x6c1c7b00, Data2: 0x0179, Data3: 0x4a6e, Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, 0x77, 0xc3, 0x02}}
)

const trafficBlockSupported = true

type trafficBlockHold struct {
	mu    sync.Mutex
	known bool
	on    bool
	local bool
	spec  outsideTunnelSpec
}

var trafficBlock trafficBlockHold

// commitTrafficBlock is what SetTrafficBlock runs in the service. A test
// replaces it; the replacement must not open the filtering engine.
var commitTrafficBlock = commitTrafficBlockWFP

func commitTrafficBlockWFP(on, local bool) error {
	trafficBlock.mu.Lock()
	defer trafficBlock.mu.Unlock()
	// The SID is in the token only after a restart. Refuse before opening
	// the engine for a turn-on: a report of off must match filters that
	// are not there, and a set already committed stays.
	if on {
		if _, err := currentServiceSID(); errors.Is(err, errTrafficBlockNeedsRestart) {
			publishMissingServiceSID(local)
			return err
		} else if err != nil {
			publishTrafficBlock(heldOn(), heldLocal(), err, true)
			return err
		}
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		err := errors.New("the traffic block needs an elevated service")
		publishTrafficBlock(heldOn(), heldLocal(), err, true)
		return err
	}
	if !on {
		if err := deleteTrafficBlock(); err != nil {
			publishTrafficBlock(heldOn(), heldLocal(), err, true)
			return err
		}
		trafficBlock.on = false
		trafficBlock.local = false
		trafficBlock.spec = outsideTunnelSpec{}
		trafficBlock.known = true
		publishTrafficBlock(false, local, nil, true)
		return nil
	}
	if err := applyTrafficBlockLocked(local); err != nil {
		if errors.Is(err, errTrafficBlockNeedsRestart) {
			publishMissingServiceSID(local)
			return err
		}
		publishTrafficBlock(heldOn(), heldLocal(), err, true)
		return err
	}
	publishTrafficBlock(true, local, nil, true)
	return nil
}

// trafficBlockInstalled reads whether a previous process left the block.
// A test replaces it and must not open the filtering engine.
var trafficBlockInstalled = readInstalledTrafficBlock

func readInstalledTrafficBlock() (bool, bool, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return false, false, errors.New("the traffic block needs an elevated service")
	}
	engine, err := openStaticWFP()
	if err != nil {
		return false, false, err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	return readTrafficBlock(engine)
}

// publishMissingServiceSID is a turn-on that cannot install. The event says
// on only when a filter set is already committed, and the hold matches it,
// so a later replay does not call the block off while it still drops traffic.
func publishMissingServiceSID(requestedLocal bool) {
	installed, local, err := trafficBlockInstalled()
	if err != nil || !installed {
		if err != nil && heldOn() {
			publishTrafficBlock(true, heldLocal(), errTrafficBlockNeedsRestart, true)
			return
		}
		trafficBlock.on = false
		trafficBlock.local = false
		trafficBlock.spec = outsideTunnelSpec{}
		trafficBlock.known = true
		publishTrafficBlock(false, requestedLocal, errTrafficBlockNeedsRestart, true)
		return
	}
	trafficBlock.spec = keptTrafficBlockSpec(trafficBlock.spec, local)
	trafficBlock.on = true
	trafficBlock.local = local
	trafficBlock.known = true
	publishTrafficBlock(true, local, errTrafficBlockNeedsRestart, true)
}

func heldOn() bool {
	if !trafficBlock.known {
		return false
	}
	return trafficBlock.on
}

func heldLocal() bool {
	if !trafficBlock.known || !trafficBlock.on {
		return false
	}
	return trafficBlock.local
}

// applyTrafficBlockLocked installs both sets for local. The caller holds
// trafficBlock.mu. A failure leaves whatever the last committed transaction
// installed.
func applyTrafficBlockLocked(local bool) error {
	sid, err := currentServiceSID()
	if err != nil {
		return err
	}
	spec := trafficBlockSpec(sid, local)
	if err := installTrafficBlock(spec); err != nil {
		return err
	}
	trafficBlock.on = true
	trafficBlock.local = local
	trafficBlock.spec = spec
	trafficBlock.known = true
	return nil
}

func trafficBlockSpec(sid string, local bool) outsideTunnelSpec {
	spec := outsideTunnelSpec{ServiceSID: sid, LocalNetworks: local}
	if luid, err := desktopTunLUID(); err == nil {
		spec.TunLUID = luid
	}
	if hotspotSharingOn() {
		if luid, ok := oneUpHotspotLUID(); ok {
			spec.HotspotLUID = luid
		}
	}
	return spec
}

// noteTrafficBlockTunnel puts the tunnel's LUID into a block that is already
// on, once the adapter exists. EngineStop does not call it: stopping the
// engine is not turning the block off.
func noteTrafficBlockTunnel() error {
	trafficBlock.mu.Lock()
	defer trafficBlock.mu.Unlock()
	if !trafficBlock.on {
		return nil
	}
	gone, err := trafficBlockGone()
	if err != nil {
		publishTrafficBlock(true, trafficBlock.local, err, false)
		return err
	}
	if gone {
		trafficBlock.on = false
		trafficBlock.local = false
		trafficBlock.spec = outsideTunnelSpec{}
		publishTrafficBlock(false, false, nil, false)
		return nil
	}
	luid, err := desktopTunLUID()
	if err != nil || luid == 0 {
		err = errors.New("the tunnel adapter has no interface id")
		publishTrafficBlock(true, trafficBlock.local, err, false)
		return err
	}
	if trafficBlock.spec.TunLUID == luid {
		return nil
	}
	spec := trafficBlock.spec
	spec.TunLUID = luid
	if err := installTrafficBlock(spec); err != nil {
		publishTrafficBlock(true, trafficBlock.local, err, false)
		return err
	}
	trafficBlock.spec = spec
	return nil
}

// refreshTrafficBlockHotspot rewrites the hotspot's DHCP and DNS permit when
// reconcile has looked at the adapter. Sharing that is on before the adapter
// exists asks again with the LUID once the adapter is up.
func refreshTrafficBlockHotspot(sharingOn bool) {
	trafficBlock.mu.Lock()
	defer trafficBlock.mu.Unlock()
	if !trafficBlock.on {
		return
	}
	var luid uint64
	if sharingOn {
		found, ok := oneUpHotspotLUID()
		if !ok {
			return
		}
		luid = found
	}
	if trafficBlock.spec.HotspotLUID == luid {
		return
	}
	gone, err := trafficBlockGone()
	if err != nil {
		logfmt.Errorf("[traffic] %v", err)
		publishTrafficBlock(true, trafficBlock.local, err, false)
		return
	}
	if gone {
		trafficBlock.on = false
		trafficBlock.local = false
		trafficBlock.spec = outsideTunnelSpec{}
		publishTrafficBlock(false, false, nil, false)
		return
	}
	spec := trafficBlock.spec
	spec.HotspotLUID = luid
	if err := installTrafficBlock(spec); err != nil {
		logfmt.Errorf("[traffic] %v", err)
		publishTrafficBlock(true, trafficBlock.local, err, false)
		return
	}
	trafficBlock.spec = spec
}

// performTrafficBlockSync is what the service runs at start and when repair
// asks it to read the block again. A test replaces it; the replacement must
// not open the filtering engine.
var performTrafficBlockSync = syncTrafficBlock

// syncTrafficBlock reads a block a previous process left and reinstalls it,
// so a stale tunnel LUID does not survive a reboot. A failure to open the
// engine sets nothing that would stop a later attempt.
func syncTrafficBlock() error {
	trafficBlock.mu.Lock()
	defer trafficBlock.mu.Unlock()
	if !windows.GetCurrentProcessToken().IsElevated() {
		err := errors.New("the traffic block needs an elevated service")
		publishTrafficBlock(heldOn(), heldLocal(), err, false)
		return err
	}
	engine, err := openStaticWFP()
	if err != nil {
		publishTrafficBlock(heldOn(), heldLocal(), err, false)
		return err
	}
	on, local, readErr := readTrafficBlock(engine)
	procFwpmEngineClose.Call(uintptr(engine))
	if readErr != nil {
		publishTrafficBlock(heldOn(), heldLocal(), readErr, false)
		return readErr
	}
	if !on {
		trafficBlock.on = false
		trafficBlock.local = false
		trafficBlock.spec = outsideTunnelSpec{}
		trafficBlock.known = true
		publishTrafficBlock(false, false, nil, false)
		return nil
	}
	if err := applyTrafficBlockLocked(local); err != nil {
		// The last committed transaction is still installed. Remember the
		// spec the next install must use, or that install drops the LAN
		// choice and, with an empty SID, the service's own permit.
		trafficBlock.spec = keptTrafficBlockSpec(trafficBlock.spec, local)
		trafficBlock.on = true
		trafficBlock.local = local
		trafficBlock.known = true
		publishTrafficBlock(true, local, err, false)
		// The SID appears only in a new process. Retrying this one cannot
		// install a permit, and would report the same failure on a timer.
		if errors.Is(err, errTrafficBlockNeedsRestart) {
			return nil
		}
		return err
	}
	publishTrafficBlock(true, local, nil, false)
	return nil
}

func trafficBlockGone() (bool, error) {
	engine, err := openStaticWFP()
	if err != nil {
		return false, err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	on, _, err := readTrafficBlock(engine)
	if err != nil {
		return false, err
	}
	return !on, nil
}

// currentServiceSID is the S-1-5-80 group in this process's token, the one
// wireguard-windows' firewall/helpers.go selects. It is present only after
// a start with the unrestricted SID the installer sets; this process does
// not change the service's configuration to obtain it. A missing group is
// errTrafficBlockNeedsRestart. An interactive process has none and is not
// permitted.
func currentServiceSID() (string, error) {
	token := windows.GetCurrentProcessToken()
	groups, err := token.GetTokenGroups()
	if err != nil {
		return "", err
	}
	for _, group := range groups.AllGroups() {
		if group.Attributes != windows.SE_GROUP_ENABLED|windows.SE_GROUP_ENABLED_BY_DEFAULT|windows.SE_GROUP_OWNER {
			continue
		}
		sid := group.Sid
		if sid == nil || !sid.IsValid() || sid.IdentifierAuthority() != windows.SECURITY_NT_AUTHORITY || sid.SubAuthorityCount() < 6 || sid.SubAuthority(0) != 80 {
			continue
		}
		return sid.String(), nil
	}
	return "", errTrafficBlockNeedsRestart
}

func desktopTunLUID() (uint64, error) {
	luid, err := winipcfg.LUIDFromGUID(adapterGUID(desktopAdapterName))
	if err != nil {
		return 0, err
	}
	if luid == 0 {
		return 0, errors.New("the tunnel adapter has no interface id")
	}
	return uint64(luid), nil
}

func hotspotSharingOn() bool {
	ctl := globalController.Load()
	if ctl == nil {
		return false
	}
	sharing := ctl.hotspot.Load()
	if sharing == nil {
		return false
	}
	sharing.mu.Lock()
	on := sharing.request.On
	sharing.mu.Unlock()
	return on
}

func oneUpHotspotLUID() (uint64, bool) {
	up, err := (&windowsHotspotOS{}).HotspotAdapters()
	if err != nil {
		return 0, false
	}
	if len(up) != 1 {
		return 0, true
	}
	luid, err := winipcfg.LUIDFromIndex(up[0])
	if err != nil {
		return 0, false
	}
	return uint64(luid), true
}

func openStaticWFP() (windows.Handle, error) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return 0, errors.New("the traffic block needs a 64-bit Windows")
	}
	name, err := windows.UTF16PtrFromString("GlitchVpnCore traffic block")
	if err != nil {
		return 0, err
	}
	session := &fwpmSession{DisplayData: fwpmDisplayData{Name: name}, TxnWaitTimeoutMillis: 15000}
	var engine windows.Handle
	result, _, _ := procFwpmEngineOpen.Call(0, rpcAuthnWinNT, 0, uintptr(unsafe.Pointer(session)), uintptr(unsafe.Pointer(&engine)))
	runtime.KeepAlive(session)
	if err := fwpmError("FwpmEngineOpen0", result); err != nil {
		return 0, err
	}
	return engine, nil
}

func wfpTxn(engine windows.Handle, fn func() error) error {
	result, _, _ := procFwpmTransactionBegin.Call(uintptr(engine), 0)
	if err := fwpmError("FwpmTransactionBegin0", result); err != nil {
		return err
	}
	if err := fn(); err != nil {
		procFwpmTransactionAbort.Call(uintptr(engine))
		return err
	}
	result, _, _ = procFwpmTransactionCommit.Call(uintptr(engine))
	if err := fwpmError("FwpmTransactionCommit0", result); err != nil {
		procFwpmTransactionAbort.Call(uintptr(engine))
		return err
	}
	return nil
}

// deleteTrafficBlock removes the provider, the sublayer and every filter of
// ours. Missing objects are success: the repair verb and a switch turned off
// both call it, and neither needs the service to be holding state.
func deleteTrafficBlock() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("the traffic block needs an elevated process")
	}
	engine, err := openStaticWFP()
	if err != nil {
		return err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	return wfpTxn(engine, func() error { return deleteOutsideTunnelObjects(engine) })
}

func installTrafficBlock(spec outsideTunnelSpec) error {
	sid, err := currentServiceSID()
	if err != nil || sid == "" {
		if err == nil {
			err = errTrafficBlockNeedsRestart
		}
		return err
	}
	// The permit is this process's SID. A spec remembered without one must
	// not install a block the service cannot pass, and a missing SID returns
	// before the transaction so the last committed set stays.
	spec = liveServiceSpec(spec, sid)
	persistent := outsideTunnelFilters(spec)
	boot := outsideTunnelBootFilters(spec)
	if len(persistent) > outsideTunnelFilterCap || len(boot) > outsideTunnelFilterCap {
		return fmt.Errorf("traffic block has %d persistent and %d boot filters", len(persistent), len(boot))
	}
	engine, err := openStaticWFP()
	if err != nil {
		return err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	var pin runtime.Pinner
	defer pin.Unpin()
	users := map[string]*userSD{}
	err = wfpTxn(engine, func() error {
		if err := deleteOutsideTunnelObjects(engine); err != nil {
			return err
		}
		if err := addTrafficBlockProvider(engine, spec.LocalNetworks); err != nil {
			return err
		}
		if err := addTrafficBlockSublayer(engine); err != nil {
			return err
		}
		if err := addTrafficBlockFilters(engine, persistent, false, users, &pin); err != nil {
			return err
		}
		return addTrafficBlockFilters(engine, boot, true, users, &pin)
	})
	runtime.KeepAlive(users)
	return err
}

func trafficBlockFilterGUID(kind byte, i int) windows.GUID {
	return windows.GUID{
		Data1: 0x6c1c7b10,
		Data2: 0x0179,
		Data3: 0x4a6e,
		Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, kind, byte(i >> 8), byte(i)},
	}
}

func addTrafficBlockProvider(engine windows.Handle, local bool) error {
	name, err := windows.UTF16PtrFromString(trafficBlockServiceName)
	if err != nil {
		return err
	}
	service, err := windows.UTF16PtrFromString(trafficBlockServiceName)
	if err != nil {
		return err
	}
	data := []byte{0}
	if local {
		data[0] = 1
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&data[0])
	provider := &fwpmProvider{
		ProviderKey:      outsideTunnelProvider,
		DisplayData:      fwpmDisplayData{Name: name},
		Flags:            fwpmProviderFlagPersistent,
		ProviderDataSize: 1,
		ProviderData:     uintptr(unsafe.Pointer(&data[0])),
		ServiceName:      service,
	}
	result, _, _ := procFwpmProviderAdd.Call(uintptr(engine), uintptr(unsafe.Pointer(provider)), 0)
	runtime.KeepAlive(provider)
	runtime.KeepAlive(data)
	if fwpmStatus(result) == fwpEAlreadyExists {
		return errors.New("the traffic block provider was already present")
	}
	return fwpmError("FwpmProviderAdd0", result)
}

func addTrafficBlockSublayer(engine windows.Handle) error {
	name, err := windows.UTF16PtrFromString("GlitchVpnCore traffic block")
	if err != nil {
		return err
	}
	subLayer := &fwpmSubLayer{
		SubLayerKey: outsideTunnelSublayer,
		DisplayData: fwpmDisplayData{Name: name},
		Flags:       fwpmSublayerFlagPersistent,
		ProviderKey: &outsideTunnelProvider,
		Weight:      wfpBlockSubLayerWeight,
	}
	result, _, _ := procFwpmSubLayerAdd.Call(uintptr(engine), uintptr(unsafe.Pointer(subLayer)), 0)
	runtime.KeepAlive(subLayer)
	if fwpmStatus(result) == fwpEAlreadyExists {
		return errors.New("the traffic block sublayer was already present")
	}
	return fwpmError("FwpmSubLayerAdd0", result)
}

func deleteTrafficBlockFilters(engine windows.Handle) error {
	for _, kind := range []byte{trafficBlockGUIDLegacy, trafficBlockGUIDPersistent, trafficBlockGUIDBoot} {
		for i := 0; i < outsideTunnelFilterCap; i++ {
			key := trafficBlockFilterGUID(kind, i)
			result, _, _ := procFwpmFilterDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)))
			switch fwpmStatus(result) {
			case 0, fwpEFilterNotFound, fwpENotFound:
			default:
				return fwpmError("FwpmFilterDeleteByKey0", result)
			}
		}
	}
	return nil
}

func deleteOutsideTunnelObjects(engine windows.Handle) error {
	if err := deleteTrafficBlockFilters(engine); err != nil {
		return err
	}
	subLayer := outsideTunnelSublayer
	result, _, _ := procFwpmSubLayerDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&subLayer)))
	switch fwpmStatus(result) {
	case 0, fwpESublayerNotFound, fwpENotFound:
	default:
		return fwpmError("FwpmSubLayerDeleteByKey0", result)
	}
	provider := outsideTunnelProvider
	result, _, _ = procFwpmProviderDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&provider)))
	switch fwpmStatus(result) {
	case 0, fwpEProviderNotFound, fwpENotFound:
		return nil
	default:
		return fwpmError("FwpmProviderDeleteByKey0", result)
	}
}

func readTrafficBlock(engine windows.Handle) (on bool, local bool, err error) {
	key := outsideTunnelProvider
	var provider uintptr
	result, _, _ := procFwpmProviderGetByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&provider)))
	if provider != 0 {
		defer procFwpmFreeMemory.Call(uintptr(unsafe.Pointer(&provider)))
	}
	switch fwpmStatus(result) {
	case 0:
		if provider == 0 {
			return false, false, errors.New("FwpmProviderGetByKey0 returned no provider")
		}
		local, err = trafficBlockLocalNetworks(provider)
		return true, local, err
	case fwpEProviderNotFound, fwpENotFound:
		return false, false, nil
	default:
		return false, false, fwpmError("FwpmProviderGetByKey0", result)
	}
}

// trafficBlockLocalNetworks reads the provider's data byte. The address is
// one the engine allocated, so the bytes are copied out; a uintptr is never
// turned back into a pointer.
func trafficBlockLocalNetworks(provider uintptr) (bool, error) {
	var layout fwpmProvider
	var size uint32
	if err := wfpMove(unsafe.Slice((*byte)(unsafe.Pointer(&size)), int(unsafe.Sizeof(size))), provider+unsafe.Offsetof(layout.ProviderDataSize)); err != nil {
		return false, err
	}
	if size < 1 {
		return false, nil
	}
	var data uintptr
	if err := wfpMove(unsafe.Slice((*byte)(unsafe.Pointer(&data)), int(unsafe.Sizeof(data))), provider+unsafe.Offsetof(layout.ProviderData)); err != nil {
		return false, err
	}
	if data == 0 {
		return false, nil
	}
	var bit [1]byte
	if err := wfpMove(bit[:], data); err != nil {
		return false, err
	}
	return bit[0]&1 == 1, nil
}

func wfpMove(dst []byte, src uintptr) error {
	if len(dst) == 0 {
		return nil
	}
	if src == 0 {
		return errors.New("WFP returned an empty buffer")
	}
	if err := procRtlMoveMemory.Find(); err != nil {
		return err
	}
	// The procedure returns void, so Call's error is only the previous
	// thread error and is ignored.
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&dst[0])), src, uintptr(len(dst)))
	runtime.KeepAlive(dst)
	return nil
}

func addTrafficBlockFilters(engine windows.Handle, filters []outsideTunnelFilter, boot bool, users map[string]*userSD, pin *runtime.Pinner) error {
	kind := byte(trafficBlockGUIDPersistent)
	if boot {
		kind = trafficBlockGUIDBoot
	}
	for i, filter := range filters {
		if err := addTrafficBlockFilter(engine, trafficBlockFilterGUID(kind, i), filter, boot, users, pin); err != nil {
			return err
		}
	}
	return nil
}

type userSD struct {
	sd   *windows.SECURITY_DESCRIPTOR
	blob *fwpByteBlob
}

type filterMem struct {
	conds []fwpmFilterCondition
	pin   runtime.Pinner
	keep  []any
}

func addTrafficBlockFilter(engine windows.Handle, key windows.GUID, filter outsideTunnelFilter, boot bool, users map[string]*userSD, pin *runtime.Pinner) error {
	mem := &filterMem{}
	defer mem.pin.Unpin()
	for _, condition := range filter.Conditions {
		if err := mem.add(condition, users, pin); err != nil {
			return err
		}
	}
	name, err := windows.UTF16PtrFromString("GlitchVpnCore " + filter.Name + " " + filter.Layer)
	if err != nil {
		return err
	}
	action := uint32(fwpActionBlock)
	if filter.Permit {
		action = fwpActionPermit
	}
	flags := uint32(fwpmFilterFlagPersistent)
	if boot {
		flags = fwpmFilterFlagBoottime
	}
	if filter.Hard && !boot {
		flags |= fwpmFilterFlagClearActionRight
	}
	layer, err := outsideTunnelLayer(filter.Layer)
	if err != nil {
		return err
	}
	fw := &fwpmFilter{
		FilterKey:   key,
		DisplayData: fwpmDisplayData{Name: name},
		Flags:       flags,
		ProviderKey: &outsideTunnelProvider,
		LayerKey:    layer,
		SubLayerKey: outsideTunnelSublayer,
		WeightType:  fwpUint8Type,
		WeightValue: uint64(filter.Weight),
		ActionType:  action,
	}
	if len(mem.conds) > 0 {
		fw.NumFilterConditions = uint32(len(mem.conds))
		fw.FilterCondition = &mem.conds[0]
	}
	var id uint64
	result, _, _ := procFwpmFilterAdd.Call(uintptr(engine), uintptr(unsafe.Pointer(fw)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(mem)
	runtime.KeepAlive(fw)
	return fwpmError("FwpmFilterAdd0", result)
}

func outsideTunnelLayer(name string) (windows.GUID, error) {
	switch name {
	case outsideTunnelConnect4:
		return layerALEAuthConnectV4, nil
	case outsideTunnelAccept4:
		return layerALEAuthRecvAcceptV4, nil
	case outsideTunnelConnect6:
		return layerALEAuthConnectV6, nil
	case outsideTunnelAccept6:
		return layerALEAuthRecvAcceptV6, nil
	default:
		return windows.GUID{}, fmt.Errorf("unknown layer %q", name)
	}
}

func (m *filterMem) add(c outsideTunnelCondition, users map[string]*userSD, pin *runtime.Pinner) error {
	switch c.Field {
	case "app":
		return errors.New("the traffic block does not permit an application id")
	case "user":
		sd, err := userSecurityDescriptor(c.Text, users, pin)
		if err != nil {
			return err
		}
		// The descriptor is shared by every layer and pinned once. Pinning
		// it again from this filter panics.
		m.conds = append(m.conds, fwpmFilterCondition{
			FieldKey:  conditionALEUserID,
			MatchType: fwpMatchEqual,
			ValueType: fwpSecurityDescriptorType,
			Value:     uintptr(unsafe.Pointer(sd.blob)),
		})
	case "interface":
		luid := new(uint64)
		*luid = c.LUID
		m.point(conditionIPLocalInterface, fwpMatchEqual, fwpUint64Type, unsafe.Pointer(luid), luid)
	case "loopback":
		m.inlineCond(conditionFlags, fwpMatchFlagsAllSet, fwpUint32Type, fwpConditionFlagIsLoopback)
	case "protocol":
		number, err := protocolNumber(c.Text)
		if err != nil {
			return err
		}
		m.inlineCond(conditionIPProtocol, fwpMatchEqual, fwpUint8Type, number)
	case "localPort", "icmpType":
		port, err := portNumber(c.Text)
		if err != nil {
			return err
		}
		m.inlineCond(conditionIPLocalPort, fwpMatchEqual, fwpUint16Type, port)
	case "remotePort", "icmpCode":
		port, err := portNumber(c.Text)
		if err != nil {
			return err
		}
		m.inlineCond(conditionIPRemotePort, fwpMatchEqual, fwpUint16Type, port)
	case "remoteAddr":
		return m.addrCond(conditionIPRemoteAddress, c.Text)
	case "localAddr":
		return m.addrCond(conditionIPLocalAddress, c.Text)
	default:
		return fmt.Errorf("unknown condition %q", c.Field)
	}
	return nil
}

func (m *filterMem) point(field windows.GUID, match, valueType uint32, p unsafe.Pointer, keep any) {
	m.pin.Pin(keep)
	m.keep = append(m.keep, keep)
	m.conds = append(m.conds, fwpmFilterCondition{
		FieldKey:  field,
		MatchType: match,
		ValueType: valueType,
		Value:     uintptr(p),
	})
}

func (m *filterMem) inlineCond(field windows.GUID, match, valueType, value uint32) {
	m.conds = append(m.conds, fwpmFilterCondition{
		FieldKey:  field,
		MatchType: match,
		ValueType: valueType,
		Value:     uintptr(value),
	})
}

func (m *filterMem) addrCond(field windows.GUID, text string) error {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return fmt.Errorf("address %q: %w", text, err)
	}
	addr := prefix.Addr()
	if addr.Is4() {
		bits := prefix.Bits()
		raw := binary.BigEndian.Uint32(addr.AsSlice())
		if bits == 32 {
			m.inlineCond(field, fwpMatchEqual, fwpUint32Type, raw)
			return nil
		}
		mask := uint32(0xFFFFFFFF) << (32 - bits)
		held := &fwpV4AddrAndMask{Addr: raw, Mask: mask}
		m.point(field, fwpMatchEqual, fwpV4AddrMaskType, unsafe.Pointer(held), held)
		return nil
	}
	if prefix.Bits() == 128 {
		exact := new([16]byte)
		*exact = addr.As16()
		m.point(field, fwpMatchEqual, fwpByteArray16Type, unsafe.Pointer(exact), exact)
		return nil
	}
	held := &fwpV6AddrAndMask{Addr: addr.As16(), Prefix: uint8(prefix.Bits())}
	m.point(field, fwpMatchEqual, fwpV6AddrMaskType, unsafe.Pointer(held), held)
	return nil
}

func protocolNumber(name string) (uint32, error) {
	switch name {
	case "udp":
		return 17, nil
	case "tcp":
		return 6, nil
	case "icmpv6":
		return 58, nil
	default:
		return 0, fmt.Errorf("unknown protocol %q", name)
	}
}

func portNumber(text string) (uint32, error) {
	n, err := strconv.Atoi(text)
	if err != nil || n < 0 || n > 65535 {
		return 0, fmt.Errorf("port %q", text)
	}
	return uint32(n), nil
}

// userSecurityDescriptor is what ALE_USER_ID matches: a security descriptor,
// not the SID itself. Owner and group have to be set or FwpmFilterAdd0
// rejects it and the condition never matches.
func userSecurityDescriptor(sidText string, users map[string]*userSD, pin *runtime.Pinner) (*userSD, error) {
	if held, ok := users[sidText]; ok {
		return held, nil
	}
	sid, err := windows.StringToSid(sidText)
	if err != nil {
		return nil, err
	}
	sd, err := securityDescriptorForSID(sid)
	if err != nil {
		return nil, err
	}
	blob := &fwpByteBlob{Size: sd.Length(), Data: (*byte)(unsafe.Pointer(sd))}
	pin.Pin(sd)
	pin.Pin(blob)
	held := &userSD{sd: sd, blob: blob}
	users[sidText] = held
	return held, nil
}

func securityDescriptorForSID(sid *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	access := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: fwpActrlMatchFilter,
		AccessMode:        windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}
	dacl, err := windows.ACLFromEntries(access, nil)
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	owner, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	if err := sd.SetOwner(owner, false); err != nil {
		return nil, err
	}
	if err := sd.SetGroup(owner, false); err != nil {
		return nil, err
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, err
	}
	relative, err := sd.ToSelfRelative()
	if err != nil {
		return nil, err
	}
	runtime.KeepAlive(owner)
	runtime.KeepAlive(sid)
	return relative, nil
}
