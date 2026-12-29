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
	"slices"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

const trafficBlockServiceName = "GlitchVpnCore"

// Fixed keys so a later process, including the repair verb, deletes the
// objects an earlier one left. The legacy kind is the first version's keys.
// The keep provider is unreferenced. The filters and the sublayer name the
// choice provider, which is how BFE ties the persistent filters to the service.
const (
	trafficBlockGUIDLegacy      = 0x77
	trafficBlockGUIDPersistent  = 0x10
	trafficBlockGUIDBoot        = 0x11
	trafficBlockGUIDFramePermit = 0x12
	trafficBlockGUIDOpen        = 0x13
)

var (
	outsideTunnelProvider     = windows.GUID{Data1: 0x6c1c7b00, Data2: 0x0179, Data3: 0x4a6e, Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, 0x77, 0xc3, 0x01}}
	outsideTunnelKeepProvider = windows.GUID{Data1: 0x6c1c7b00, Data2: 0x0179, Data3: 0x4a6e, Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, 0x77, 0xc3, 0x03}}
	outsideTunnelSublayer     = windows.GUID{Data1: 0x6c1c7b00, Data2: 0x0179, Data3: 0x4a6e, Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, 0x77, 0xc3, 0x02}}
)

const trafficBlockSupported = true

type trafficBlockHold struct {
	known     bool
	on        bool
	local     bool
	spec      outsideTunnelSpec
	record    trafficBlockRecord
	deadline  time.Time
	trial     uint64
	nextTrial uint64
}

var trafficBlock trafficBlockHold

// commitTrafficBlock is what SetTrafficBlock runs in the service. A test
// replaces it; the replacement must not open the filtering engine.
var commitTrafficBlock = commitTrafficBlockWFP

func commitTrafficBlockWFP(req trafficBlockRequest) error {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	endFetchPass()
	endPings() // it changes who is asked for a name
	// The SID is in the token only after a restart, and a service that is
	// not automatic gets its persistent filters disabled by BFE. Refuse a
	// turn-on before opening the engine: a report of off must match filters
	// that are not there, and a set already committed stays. A keep and a
	// turn-off are not that check: a turn-off is the escape, and a keep
	// confirms a block that is already installed.
	if req.On && !req.Keep {
		if err := refuseUnlessAutomatic(); err != nil {
			if errors.Is(err, errTrafficBlockNotAutomatic) {
				publishTrafficBlockRefusal(req.LocalNetworks, err)
			} else {
				publishTrafficBlockLocked(heldOn(), heldLocal(), err, true)
			}
			return err
		}
		if _, err := currentServiceSID(); errors.Is(err, errTrafficBlockNeedsRestart) {
			publishTrafficBlockRefusal(req.LocalNetworks, err)
			return err
		} else if err != nil {
			publishTrafficBlockLocked(heldOn(), heldLocal(), err, true)
			return err
		}
		if !windows.GetCurrentProcessToken().IsElevated() {
			err := errors.New("the traffic block needs an elevated service")
			publishTrafficBlockLocked(heldOn(), heldLocal(), err, true)
			return err
		}
	}
	change, err := changeTrafficBlock(currentTrafficBlockView(), req, time.Now())
	if err != nil {
		return err
	}
	return performTrafficBlockChangeLocked(change)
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
	snap, err := readTrafficBlockSnapshot(engine)
	if err != nil {
		return false, false, err
	}
	return snap.Enforcing, snap.Local, nil
}

// publishTrafficBlockRefusal is a turn-on that cannot install. The event says
// on only when the block-all filters are in effect, and the hold matches
// them, so a later replay does not call the block off while it still drops
// traffic.
func publishTrafficBlockRefusal(requestedLocal bool, problem error) {
	installed, local, err := trafficBlockInstalled()
	if err != nil || !installed {
		if err != nil && heldOn() {
			publishTrafficBlockLocked(true, heldLocal(), problem, true)
			return
		}
		trafficBlock.on = false
		trafficBlock.local = false
		trafficBlock.spec = outsideTunnelSpec{}
		trafficBlock.known = true
		publishTrafficBlockLocked(false, requestedLocal, problem, true)
		return
	}
	trafficBlock.spec = keptTrafficBlockSpec(trafficBlock.spec, local)
	trafficBlock.on = true
	trafficBlock.local = local
	trafficBlock.known = true
	publishTrafficBlockLocked(true, local, problem, true)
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
// trafficBlockMu. A failure leaves whatever the last committed transaction
// installed.
func applyTrafficBlockLocked(local bool, rec trafficBlockRecord) error {
	sid, err := currentServiceSID()
	if err != nil {
		return err
	}
	_ = keepTunnelAddressInside()
	liftOlderFlowsLocked()
	spec := trafficBlockSpec(sid, local)
	if err := installTrafficBlock(spec, rec); err != nil {
		return err
	}
	trafficBlock.on = true
	trafficBlock.local = local
	trafficBlock.spec = spec
	trafficBlock.record = rec
	trafficBlock.known = true
	holdOpenConnections(spec) // one may have opened as the filters were written
	return nil
}

func trafficBlockSpec(sid string, local bool) outsideTunnelSpec {
	spec := outsideTunnelSpec{ServiceSID: sid, LocalNetworks: local}
	if luid, err := desktopTunLUID(); err == nil {
		spec.TunLUID = luid
	}
	if hotspotSharingOn() {
		spec.HotspotLUID, _ = oneUpHotspotLUID()
		spec.HotspotMAC = trafficBlockInterfaceMAC(winipcfg.LUID(spec.HotspotLUID))
	}
	spec.UplinkMACs, _ = trafficBlockUplinkMACs()
	return spec
}

// noteTrafficBlockTunnel puts the tunnel's LUID into a block that is already
// on, once the adapter exists, and keeps the tunnel's address inside: a start
// fails when that cannot be done while the block is on. EngineStop does not call it: stopping the
// engine is not turning the block off.
func noteTrafficBlockTunnel() error {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	kept := keepTunnelAddressInside()
	luid, err := desktopTunLUID()
	if !trafficBlock.on {
		sessionReplace.followTunnel(luid)
		return nil
	}
	if kept != nil {
		return kept
	}
	ready := err == nil && luid != 0
	next := trafficBlock.spec
	unchanged := false
	if ready {
		next.TunLUID = luid
		unchanged = trafficBlock.spec.TunLUID == luid
	}
	return commitTrafficBlockRefresh(next, unchanged, ready, errors.New("the tunnel adapter has no interface id"))
}

// refreshTrafficBlockHotspot rewrites the hotspot's DHCP and DNS permit when
// reconcile has looked at the adapter. Sharing that is on before the adapter
// exists asks again with the LUID once the adapter is up.
func init() {
	refreshTrafficBlockHotspot = refreshInstalledHotspotPermit
}

func refreshInstalledHotspotPermit() {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	refreshTrafficBlockInterfacesLocked()
}

func refreshTrafficBlockInterfacesLocked() {
	if !heldOn() {
		return
	}
	next := trafficBlock.spec
	if !hotspotSharingOn() {
		next.HotspotLUID, next.HotspotMAC = 0, [6]byte{}
	} else if luid, ok := oneUpHotspotLUID(); ok {
		next.HotspotLUID = luid
		next.HotspotMAC = trafficBlockInterfaceMAC(winipcfg.LUID(luid))
	}
	if uplinks, err := trafficBlockUplinkMACs(); err == nil {
		next.UplinkMACs = uplinks
	}
	if next.HotspotLUID == trafficBlock.spec.HotspotLUID && next.HotspotMAC == trafficBlock.spec.HotspotMAC &&
		slices.Equal(next.UplinkMACs, trafficBlock.spec.UplinkMACs) {
		return
	}
	if err := commitTrafficBlockRefresh(next, false, true, nil); err != nil {
		logfmt.Errorf("[traffic] %v", err)
	}
}

// commitTrafficBlockRefresh reads the choice provider and, when the permit changed,
// writes it in that same transaction. A repair cannot land between the two
// and still leave the block it removed.
func commitTrafficBlockRefresh(next outsideTunnelSpec, unchanged, ready bool, notReady error) error {
	engine, err := openStaticWFP()
	if err != nil {
		publishTrafficBlockLocked(true, trafficBlock.local, err, false)
		return err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))

	if !unchanged && ready {
		blockAdapter.pause()
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	users := map[string]*userSD{}
	var readOK bool
	var write, forget, failed bool
	written := next
	txErr := wfpTxn(engine, func() error {
		rec, err := readTrafficBlockProvider(engine)
		if err != nil {
			return err
		}
		readOK = true
		write, forget, failed = planTrafficBlockRefresh(rec.Present, unchanged, ready)
		if !write {
			return nil
		}
		sid, err := currentServiceSID()
		if err != nil || sid == "" {
			if err == nil {
				err = errTrafficBlockNeedsRestart
			}
			return err
		}
		written = liveServiceSpec(next, sid)
		return writeTrafficBlock(engine, written, preservedTrafficBlockRecord(written.LocalNetworks), users, &pin)
	})
	runtime.KeepAlive(users)
	if !readOK {
		if txErr == nil {
			txErr = errors.New("the traffic block was not read")
		}
		publishTrafficBlockLocked(true, trafficBlock.local, txErr, false)
		return txErr
	}
	if forget {
		forgetTrafficBlockWaitLocked()
		trafficBlock.on = false
		trafficBlock.local = false
		trafficBlock.spec = outsideTunnelSpec{}
		publishTrafficBlockLocked(false, false, nil, false)
		return nil
	}
	if failed {
		publishTrafficBlockLocked(true, trafficBlock.local, notReady, false)
		return notReady
	}
	if !write {
		return nil
	}
	if txErr != nil {
		publishTrafficBlockLocked(true, trafficBlock.local, txErr, false)
		return txErr
	}
	blockAdapter.rulesReady = true
	trafficBlock.spec = written
	trafficBlock.record = preservedTrafficBlockRecord(written.LocalNetworks)
	publishTrafficBlockLocked(true, trafficBlock.local, nil, false)
	return nil
}

// performTrafficBlockSync is what the service runs at start and when repair
// asks it to read the block again. A test replaces it; the replacement must
// not open the filtering engine.
var performTrafficBlockSync = syncTrafficBlock

// openEngineToSync is replaced by a test of the sync itself.
var openEngineToSync = openStaticWFP

// syncTrafficBlock reads a block a previous process left and reinstalls it
// in that same transaction, so a repair cannot land between the read and
// the install and still exit 0. A failure to open the engine sets nothing
// that would stop a later attempt. Filters BFE has disabled, or that are
// missing while the provider remains, are installed again from the stored
// choice; they are not reported as on if that install fails.
func syncTrafficBlock() error {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	endFetchPass()
	endPings()
	if !windows.GetCurrentProcessToken().IsElevated() {
		err := errors.New("the traffic block needs an elevated service")
		publishTrafficBlockLocked(heldOn(), heldLocal(), err, false)
		return err
	}
	engine, err := openEngineToSync()
	if err != nil {
		publishTrafficBlockLocked(heldOn(), heldLocal(), err, false)
		return err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))

	var snap trafficBlockSnapshot
	var readOK bool
	var installed outsideTunnelSpec
	var pin runtime.Pinner
	defer pin.Unpin()
	users := map[string]*userSD{}
	preserve := false
	reverted := false
	var settled trafficBlockView
	var settledEvent trafficBlockEvent
	blockAdapter.pause()
	txErr := wfpTxn(engine, func() error {
		var readErr error
		snap, readErr = readTrafficBlockSnapshot(engine)
		if readErr != nil {
			return readErr
		}
		readOK = true
		// A wait this process armed is refreshed, not put back. A wait a
		// previous process left is put back in this same transaction.
		if snap.Record.Awaiting && trafficBlock.record.Awaiting && trafficBlock.deadline.After(time.Now()) {
			preserve = true
			if err := refuseUnlessAutomatic(); err != nil {
				return err
			}
			sid, err := currentServiceSID()
			if err != nil {
				return err
			}
			installed = liveServiceSpec(trafficBlockSpec(sid, trafficBlock.local), sid)
			return writeTrafficBlock(engine, installed, trafficBlock.record, users, &pin)
		}
		if snap.Record.Awaiting {
			var ok bool
			var change trafficBlockChange
			settled, change, ok = settleAwaitingTrafficBlock(snap.Record)
			if !ok {
				return errors.New("the traffic block wait was not settled")
			}
			written, err := commitSettledRecord(engine, settled.Record, users, &pin)
			if err != nil {
				return err
			}
			installed = written
			settledEvent = change.Event
			reverted = true
			return nil
		}
		if snap.Record.Tombstone || !snap.Stored {
			return nil
		}
		if err := refuseUnlessAutomatic(); err != nil {
			return err
		}
		sid, err := currentServiceSID()
		if err != nil {
			return err
		}
		installed = liveServiceSpec(trafficBlockSpec(sid, snap.Local), sid)
		kept := trafficBlockRecord{Present: true, Choice: true, Local: snap.Local, NotKept: snap.Record.NotKept}
		return writeTrafficBlock(engine, installed, kept, users, &pin)
	})
	runtime.KeepAlive(users)
	if !readOK {
		if txErr == nil {
			txErr = errors.New("the traffic block was not read")
		}
		publishTrafficBlockLocked(heldOn(), heldLocal(), txErr, false)
		return txErr
	}
	if preserve {
		if txErr != nil {
			publishTrafficBlockLocked(heldOn(), heldLocal(), txErr, false)
			if errors.Is(txErr, errTrafficBlockNeedsRestart) {
				return nil
			}
			return txErr
		}
		blockAdapter.rulesReady = true
		trafficBlock.spec = installed
		publishTrafficBlockLocked(true, trafficBlock.local, nil, false)
		return nil
	}
	if snap.Record.Awaiting {
		if txErr != nil {
			// The transaction aborted, so the unconfirmed filters are still
			// installed. Remember them, including the state to restore, or a
			// later turn-on treats the block as off and a deadline deletes it.
			trafficBlock.known = true
			trafficBlock.on = snap.Enforcing
			trafficBlock.local = snap.Local
			trafficBlock.record = snap.Record
			trafficBlock.deadline = time.Time{}
			trafficBlock.spec = keptTrafficBlockSpec(trafficBlock.spec, snap.Local)
			publishTrafficBlockLocked(snap.Enforcing, snap.Local, txErr, false)
			if errors.Is(txErr, errTrafficBlockNeedsRestart) {
				return nil
			}
			return txErr
		}
		if reverted {
			blockAdapter.rulesReady = settled.On
			adoptTrafficBlockViewLocked(settled, installed)
			publishTrafficBlockNoticeLocked(settledEvent, nil, false, false)
		}
		return nil
	}
	if snap.Record.Tombstone {
		if txErr != nil {
			publishTrafficBlockLocked(heldOn(), heldLocal(), txErr, false)
			return txErr
		}
		adoptTrafficBlockViewLocked(trafficBlockView{Known: true, Record: snap.Record}, outsideTunnelSpec{})
		publishTrafficBlockLocked(false, false, nil, false)
		return nil
	}
	if !snap.Stored {
		forgetTrafficBlockWaitLocked()
		trafficBlock.on = false
		trafficBlock.local = false
		trafficBlock.spec = outsideTunnelSpec{}
		trafficBlock.known = true
		publishTrafficBlockLocked(false, false, nil, false)
		return nil
	}
	on, local := trafficBlockAfterSync(snap, txErr != nil)
	if txErr == nil {
		blockAdapter.rulesReady = true
		trafficBlock.spec = installed
		trafficBlock.record = trafficBlockRecord{Present: true, Choice: true, Local: snap.Local, NotKept: snap.Record.NotKept}
	} else {
		// The transaction aborted, so a set that was enforcing is still
		// installed. Remember the spec the next install must use, or that
		// install drops the LAN choice and, with an empty SID, the permit.
		trafficBlock.spec = keptTrafficBlockSpec(trafficBlock.spec, snap.Local)
		trafficBlock.record = snap.Record
	}
	trafficBlock.on = on
	trafficBlock.local = snap.Local
	trafficBlock.known = true
	publishTrafficBlockLocked(on, local, txErr, false)
	// The SID appears only in a new process. Retrying this one cannot
	// install a permit, and would report the same failure on a timer.
	if errors.Is(txErr, errTrafficBlockNeedsRestart) {
		return nil
	}
	return txErr
}

// currentServiceSID is the S-1-5-80 group in this process's token, the one
// wireguard-windows' firewall/helpers.go selects. It is present only after
// a start with the unrestricted SID the installer sets; this process does
// not change the service's configuration to obtain it. A missing group is
// errTrafficBlockNeedsRestart. An interactive process has none and is not
// permitted. A test replaces it and must not read a token.
var currentServiceSID = readCurrentServiceSID

func readCurrentServiceSID() (string, error) {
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

// serviceStartsAutomatically reads the service's start type. It never
// changes it. A test replaces it and must not open the service manager.
var serviceStartsAutomatically = queryServiceStartsAutomatically

func refuseUnlessAutomatic() error {
	automatic, err := serviceStartsAutomatically()
	if err != nil {
		return err
	}
	if !automatic {
		return errTrafficBlockNotAutomatic
	}
	return nil
}

func queryServiceStartsAutomatically() (bool, error) {
	return serviceStartIsAutomatic(trafficBlockServiceName)
}

// serviceStartIsAutomatic reads StartType. The buffer is uint64 words:
// QUERY_SERVICE_CONFIG holds pointers, and a byte slice is not aligned for them.
func serviceStartIsAutomatic(name string) (bool, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, fmt.Errorf("open the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(manager)
	serviceName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	service, err := windows.OpenService(manager, serviceName, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return false, fmt.Errorf("open the service: %w", err)
	}
	defer windows.CloseServiceHandle(service)
	words := make([]uint64, 1024/8)
	var needed uint32
	for i := 0; i < 4; i++ {
		nbytes := uint32(len(words) * int(unsafe.Sizeof(words[0])))
		if nbytes == 0 {
			return false, errors.New("the service config is empty")
		}
		cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&words[0]))
		err = windows.QueryServiceConfig(service, cfg, nbytes, &needed)
		if err == nil {
			return cfg.StartType == windows.SERVICE_AUTO_START, nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || needed <= nbytes {
			return false, fmt.Errorf("query the service: %w", err)
		}
		words = make([]uint64, (int(needed)+7)/8)
	}
	return false, errors.New("query the service: config did not fit")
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
	return openTrafficBlockWFP("GlitchVpnCore traffic block", 0)
}

func openTrafficBlockWFP(display string, flags uint32) (windows.Handle, error) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return 0, errors.New("the traffic block needs a 64-bit Windows")
	}
	name, err := windows.UTF16PtrFromString(display)
	if err != nil {
		return 0, err
	}
	session := &fwpmSession{Flags: flags, DisplayData: fwpmDisplayData{Name: name}, TxnWaitTimeoutMillis: 15000}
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

// installTrafficBlock, deleteInstalledTrafficBlock and
// trafficBlockProviderPresent are engine calls of the switch and of the repair
// verb. A test replaces them and must not open the engine.
var installTrafficBlock = installTrafficBlockWFP
var deleteInstalledTrafficBlock = deleteTrafficBlock
var trafficBlockProviderPresent = readTrafficBlockProviderPresent

// errTrafficBlockProviderRemains is a repair whose delete did not leave the
// provider gone, so it must not exit 0.
var errTrafficBlockProviderRemains = errors.New("the traffic block provider is still installed")

// repairTrafficBlock deletes the block. It succeeds only once a following
// read shows both providers gone, then tells a running service to read again.
func repairTrafficBlock() error {
	if err := deleteInstalledTrafficBlock(); err != nil {
		if !errors.Is(err, errTrafficBlockPermitOwned) {
			return err
		}
		if err := stopServiceForTrafficBlockRepair(); err != nil {
			return err
		}
		if err := deleteInstalledTrafficBlock(); err != nil {
			return err
		}
	}
	present, err := trafficBlockProviderPresent()
	if err != nil {
		return err
	}
	if present {
		return errTrafficBlockProviderRemains
	}
	return serviceSyncTrafficBlock()
}

func readTrafficBlockProviderPresent() (bool, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return false, errors.New("the traffic block needs an elevated process")
	}
	engine, err := openStaticWFP()
	if err != nil {
		return false, err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	choice, err := readTrafficBlockProvider(engine)
	if err != nil {
		return false, err
	}
	keep, err := readTrafficBlockKeep(engine)
	if err != nil {
		return false, err
	}
	return choice.Present || keep.Present, nil
}

// deleteTrafficBlock removes both providers, the sublayers and every filter of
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

func installTrafficBlockWFP(spec outsideTunnelSpec, rec trafficBlockRecord) error {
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
	engine, err := openStaticWFP()
	if err != nil {
		return err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	var pin runtime.Pinner
	defer pin.Unpin()
	users := map[string]*userSD{}
	blockAdapter.pause()
	err = wfpTxn(engine, func() error {
		return writeTrafficBlock(engine, spec, rec, users, &pin)
	})
	runtime.KeepAlive(users)
	if err == nil {
		blockAdapter.rulesReady = true
	}
	return err
}

// writeTrafficBlock replaces both providers, the sublayer, both filter sets and
// the filters of the open connections. The caller holds a WFP transaction. A
// service that is not automatic is refused before anything is deleted: BFE
// would add the new filters disabled.
func writeTrafficBlock(engine windows.Handle, spec outsideTunnelSpec, rec trafficBlockRecord, users map[string]*userSD, pin *runtime.Pinner) error {
	if err := refuseUnlessAutomatic(); err != nil {
		return err
	}
	if spec.ServiceSID == "" {
		return errTrafficBlockNeedsRestart
	}
	if !rec.Present {
		rec = trafficBlockRecord{Present: true, Choice: true, Local: spec.LocalNetworks}
	}
	persistent := outsideTunnelFilters(spec)
	boot := outsideTunnelBootFilters(spec)
	if len(persistent) > outsideTunnelFilterCap || len(boot) > outsideTunnelFilterCap {
		return fmt.Errorf("traffic block has %d persistent and %d boot filters", len(persistent), len(boot))
	}
	if err := deleteOutsideTunnelObjects(engine); err != nil {
		return err
	}
	if rec.Tombstone || !rec.Choice {
		if rec.hasKeepState() {
			return addTrafficBlockKeep(engine, rec)
		}
		return nil
	}
	if err := addTrafficBlockProvider(engine, rec); err != nil {
		return err
	}
	if err := addTrafficBlockSublayer(engine); err != nil {
		return err
	}
	if err := addTrafficBlockFilters(engine, persistent, false, users, pin); err != nil {
		return err
	}
	if err := addTrafficBlockFilters(engine, boot, true, users, pin); err != nil {
		return err
	}
	writeOpenConnectionsWithBlock(engine, spec)
	if rec.hasKeepState() {
		return addTrafficBlockKeep(engine, rec)
	}
	return nil
}

func trafficBlockFilterGUID(kind byte, i int) windows.GUID {
	return windows.GUID{
		Data1: 0x6c1c7b10,
		Data2: 0x0179,
		Data3: 0x4a6e,
		Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, kind, byte(i >> 8), byte(i)},
	}
}

func addTrafficBlockProvider(engine windows.Handle, rec trafficBlockRecord) error {
	data := rec.choiceData()
	if len(data) == 0 {
		data = []byte{0}
	}
	return addWFPProvider(engine, outsideTunnelProvider, trafficBlockServiceName, data)
}

func addTrafficBlockKeep(engine windows.Handle, rec trafficBlockRecord) error {
	data := rec.keepData()
	if len(data) == 0 {
		return errors.New("the traffic block keep provider has no record")
	}
	return addWFPProvider(engine, outsideTunnelKeepProvider, "GlitchVpnCore traffic block keep", data)
}

func addWFPProvider(engine windows.Handle, key windows.GUID, display string, data []byte) error {
	name, err := windows.UTF16PtrFromString(display)
	if err != nil {
		return err
	}
	service, err := windows.UTF16PtrFromString(trafficBlockServiceName)
	if err != nil {
		return err
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&data[0])
	provider := &fwpmProvider{
		ProviderKey:      key,
		DisplayData:      fwpmDisplayData{Name: name},
		Flags:            fwpmProviderFlagPersistent,
		ProviderDataSize: uint32(len(data)),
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
	subLayer := trafficBlockWFPSubLayer(name)
	result, _, _ := procFwpmSubLayerAdd.Call(uintptr(engine), uintptr(unsafe.Pointer(&subLayer)), 0)
	runtime.KeepAlive(&subLayer)
	if fwpmStatus(result) == fwpEAlreadyExists {
		return errors.New("the traffic block sublayer was already present")
	}
	return fwpmError("FwpmSubLayerAdd0", result)
}

func trafficBlockWFPSubLayer(name *uint16) fwpmSubLayer {
	return fwpmSubLayer{
		SubLayerKey: outsideTunnelSublayer,
		DisplayData: fwpmDisplayData{Name: name},
		Flags:       fwpmSublayerFlagPersistent,
		ProviderKey: &outsideTunnelProvider,
		Weight:      wfpBlockSubLayerWeight,
	}
}

var errTrafficBlockPermitOwned = errors.New("the service holds the dynamic traffic block permit")

func deleteTrafficBlockFramePermit(engine windows.Handle, key windows.GUID) error {
	result, _, _ := procFwpmFilterDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)))
	switch fwpmStatus(result) {
	case 0, fwpEFilterNotFound, fwpENotFound:
		return nil
	case fwpEWrongSession:
		return errTrafficBlockPermitOwned
	default:
		return fwpmError("FwpmFilterDeleteByKey0", result)
	}
}

func deleteTrafficBlockFilters(engine windows.Handle) error {
	if err := deleteTrafficBlockFramePermit(engine, trafficBlockFilterGUID(trafficBlockGUIDFramePermit, 0)); err != nil {
		return err
	}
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
	if err := deleteWFPSublayer(engine, outsideTunnelSublayer); err != nil {
		return err
	}
	if err := deleteOpenConnections(engine); err != nil {
		return err
	}
	return deleteTrafficBlockProviders(engine)
}

func deleteWFPSublayer(engine windows.Handle, key windows.GUID) error {
	result, _, _ := procFwpmSubLayerDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)))
	switch fwpmStatus(result) {
	case 0, fwpESublayerNotFound, fwpENotFound:
		return nil
	default:
		return fwpmError("FwpmSubLayerDeleteByKey0", result)
	}
}

// trafficBlockProviderKeys is every provider of ours. Repair, a turn-off and
// the uninstaller's repair delete the list. The keep provider is on it so a
// mark does not outlive the block.
func trafficBlockProviderKeys() []windows.GUID {
	return []windows.GUID{outsideTunnelProvider, outsideTunnelKeepProvider}
}

// trafficBlockMarkProvider is the provider a cleared mark replaces. It is
// not the one the filters name.
func trafficBlockMarkProvider() windows.GUID {
	return outsideTunnelKeepProvider
}

func deleteTrafficBlockProviders(engine windows.Handle) error {
	for _, key := range trafficBlockProviderKeys() {
		if err := deleteTrafficBlockProvider(engine, key); err != nil {
			return err
		}
	}
	return nil
}

func deleteTrafficBlockProvider(engine windows.Handle, key windows.GUID) error {
	result, _, _ := procFwpmProviderDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)))
	switch fwpmStatus(result) {
	case 0, fwpEProviderNotFound, fwpENotFound:
		return nil
	default:
		return fwpmError("FwpmProviderDeleteByKey0", result)
	}
}

func readTrafficBlockSnapshot(engine windows.Handle) (trafficBlockSnapshot, error) {
	rec, err := readTrafficBlockState(engine)
	if err != nil || !rec.Present {
		return trafficBlockSnapshot{}, err
	}
	blockAll, disabled, err := readPersistentBlockAll(engine)
	if err != nil {
		return trafficBlockSnapshot{}, err
	}
	return trafficBlockSnapshot{
		Stored:    rec.Choice && !rec.Awaiting && !rec.Tombstone,
		Local:     rec.Local,
		Enforcing: trafficBlockEnforcing(blockAll, disabled),
		Record:    rec,
	}, nil
}

func readTrafficBlockState(engine windows.Handle) (trafficBlockRecord, error) {
	choice, err := readTrafficBlockProvider(engine)
	if err != nil {
		return trafficBlockRecord{}, err
	}
	keep, err := readTrafficBlockKeep(engine)
	if err != nil {
		return trafficBlockRecord{}, err
	}
	return combineTrafficBlockRecords(choice, keep), nil
}

// readTrafficBlockProvider reads the choice provider. Its data is the
// installed block; a second byte left by an older build is not a wait.
func readTrafficBlockProvider(engine windows.Handle) (trafficBlockRecord, error) {
	found, data, err := readTrafficBlockProviderData(engine, outsideTunnelProvider)
	if err != nil || !found {
		return trafficBlockRecord{}, err
	}
	return decodeTrafficBlockChoice(data), nil
}

// readTrafficBlockKeep reads the keep provider. Missing is nothing waiting
// and no mark. Present stays set when the object exists, so repair still
// sees a provider whose record does not decode.
func readTrafficBlockKeep(engine windows.Handle) (trafficBlockRecord, error) {
	found, data, err := readTrafficBlockProviderData(engine, outsideTunnelKeepProvider)
	if err != nil || !found {
		return trafficBlockRecord{}, err
	}
	rec := decodeTrafficBlockKeep(data)
	rec.Present = true
	return rec, nil
}

func readTrafficBlockProviderData(engine windows.Handle, key windows.GUID) (found bool, data []byte, err error) {
	var provider uintptr
	result, _, _ := procFwpmProviderGetByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&provider)))
	if provider != 0 {
		defer procFwpmFreeMemory.Call(uintptr(unsafe.Pointer(&provider)))
	}
	switch fwpmStatus(result) {
	case 0:
		if provider == 0 {
			return false, nil, errors.New("FwpmProviderGetByKey0 returned no provider")
		}
		data, err = trafficBlockProviderBytes(provider)
		return true, data, err
	case fwpEProviderNotFound, fwpENotFound:
		return false, nil, nil
	default:
		return false, nil, fwpmError("FwpmProviderGetByKey0", result)
	}
}

// trafficBlockProviderBytes copies the provider's data. The address is one
// the engine allocated, so the bytes are copied out; a uintptr is never
// turned back into a pointer.
func trafficBlockProviderBytes(provider uintptr) ([]byte, error) {
	var layout fwpmProvider
	size, err := wfpUint32(provider, unsafe.Offsetof(layout.ProviderDataSize))
	if err != nil {
		return nil, err
	}
	if size == 0 {
		return nil, nil
	}
	// A keep record is two flag bytes and, when a wait names one, an 8-byte trial.
	if size > 16 {
		size = 16
	}
	var data uintptr
	if err := wfpMove(unsafe.Slice((*byte)(unsafe.Pointer(&data)), int(unsafe.Sizeof(data))), provider+unsafe.Offsetof(layout.ProviderData)); err != nil {
		return nil, err
	}
	if data == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	if err := wfpMove(buf, data); err != nil {
		return nil, err
	}
	return buf, nil
}

// readPersistentBlockAll counts the persistent block-all filters and how many
// of them BFE has marked disabled. A disabled filter is present and not in effect.
func readPersistentBlockAll(engine windows.Handle) (present int, disabled int, err error) {
	counts := map[uint32]int{
		layerALEAuthConnectV4.Data1: 0, layerALEAuthRecvAcceptV4.Data1: 0,
		layerALEAuthConnectV6.Data1: 0, layerALEAuthRecvAcceptV6.Data1: 0,
		layerInboundMACFrameEthernet.Data1: 0,
	}
	for i := 0; i < outsideTunnelFilterCap; i++ {
		filter, err := readFilterByKey(engine, trafficBlockFilterGUID(trafficBlockGUIDPersistent, i))
		if err != nil {
			return 0, 0, err
		}
		if !filterWeightIsBlockAll(filter.WeightType, filter.WeightValue) || filter.ActionType != fwpActionBlock {
			continue
		}
		if _, known := counts[filter.LayerKey.Data1]; !known {
			continue
		}
		counts[filter.LayerKey.Data1]++
		if filter.Flags&fwpmFilterFlagDisabled != 0 {
			disabled++
		}
	}
	for layer, count := range counts {
		if layer == layerInboundMACFrameEthernet.Data1 {
			present += min(count, 2)
		} else if count != 0 {
			present++
		}
	}
	return present, disabled, nil
}

func readFilterByKey(engine windows.Handle, key windows.GUID) (fwpmFilter, error) {
	var filter uintptr
	result, _, _ := procFwpmFilterGetByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&filter)))
	if filter != 0 {
		defer procFwpmFreeMemory.Call(uintptr(unsafe.Pointer(&filter)))
	}
	var data fwpmFilter
	switch fwpmStatus(result) {
	case fwpEFilterNotFound, fwpENotFound:
		return data, nil
	case 0:
		if filter == 0 {
			return data, errors.New("FwpmFilterGetByKey0 returned no filter")
		}
		flags, err := wfpUint32(filter, unsafe.Offsetof(data.Flags))
		if err != nil {
			return data, err
		}
		layer, err := wfpUint32(filter, unsafe.Offsetof(data.LayerKey))
		if err != nil {
			return data, err
		}
		weightType, err := wfpUint32(filter, unsafe.Offsetof(data.WeightType))
		if err != nil {
			return data, err
		}
		weight, err := wfpUint64(filter, unsafe.Offsetof(data.WeightValue))
		if err != nil {
			return data, err
		}
		action, err := wfpUint32(filter, unsafe.Offsetof(data.ActionType))
		if err != nil {
			return data, err
		}
		data.Flags, data.LayerKey.Data1, data.WeightType, data.WeightValue, data.ActionType = flags, layer, weightType, weight, action
		return data, nil
	default:
		return data, fwpmError("FwpmFilterGetByKey0", result)
	}
}

// filterWeightIsBlockAll is a weight of 0 stored as FWP_UINT8. That value
// sits in the low byte; the other seven bytes of the union are not the weight.
func filterWeightIsBlockAll(weightType uint32, weight uint64) bool {
	return weightType == fwpUint8Type && uint8(weight) == 0
}

func wfpUint32(src uintptr, offset uintptr) (uint32, error) {
	var v uint32
	err := wfpMove(unsafe.Slice((*byte)(unsafe.Pointer(&v)), int(unsafe.Sizeof(v))), src+offset)
	return v, err
}

func wfpUint64(src uintptr, offset uintptr) (uint64, error) {
	var v uint64
	err := wfpMove(unsafe.Slice((*byte)(unsafe.Pointer(&v)), int(unsafe.Sizeof(v))), src+offset)
	return v, err
}

// replayTrafficBlockFromObservation answers a replay from WFP when the
// service has pointed trafficBlockObserved at it. The caller holds trafficBlockMu.
func replayTrafficBlockFromObservation() bool {
	observe := trafficBlockObserved
	if observe == nil {
		return false
	}
	now := time.Now()
	if trafficBlock.record.Awaiting && trafficBlock.deadline.After(now) {
		trafficBlock.known = true
		trafficBlock.on = true
		publishTrafficBlockLocked(true, trafficBlock.local, nil, true)
		return true
	}
	if trafficBlockStored != nil {
		rec, err := trafficBlockStored()
		if err != nil {
			publishTrafficBlockLocked(heldOn(), heldLocal(), err, true)
			return true
		}
		if rec.Awaiting {
			if err := revertStoredTrafficBlockLocked(rec); err != nil {
				return true
			}
		} else if rec.NotKept && !trafficBlock.record.NotKept {
			on, local, err := observe()
			if err != nil {
				publishTrafficBlockLocked(heldOn(), heldLocal(), err, true)
				return true
			}
			if change, ok := deliverTrafficBlockNotKept(trafficBlockView{
				Known:  true,
				On:     on,
				Local:  local,
				Record: rec,
			}); ok {
				_ = performTrafficBlockChangeLocked(change)
				return true
			}
		}
	}
	if change, ok := deliverTrafficBlockNotKept(currentTrafficBlockView()); ok {
		_ = performTrafficBlockChangeLocked(change)
		return true
	}
	on, local, err := observe()
	if err != nil {
		publishTrafficBlockLocked(heldOn(), heldLocal(), err, true)
		return true
	}
	if !on {
		forgetTrafficBlockWaitLocked()
		trafficBlock.on = false
		trafficBlock.local = false
		trafficBlock.spec = outsideTunnelSpec{}
		trafficBlock.known = true
		publishTrafficBlockLocked(false, local, nil, true)
		return true
	}
	trafficBlock.spec = keptTrafficBlockSpec(trafficBlock.spec, local)
	trafficBlock.on = true
	trafficBlock.local = local
	trafficBlock.known = true
	publishTrafficBlockLocked(true, local, nil, true)
	return true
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
		flags := uint32(fwpmFilterFlagPersistent)
		if boot {
			flags = fwpmFilterFlagBoottime
		} else if filter.Hard {
			flags |= fwpmFilterFlagClearActionRight
		}
		if err := addTrafficBlockFilter(engine, trafficBlockFilterGUID(kind, i), outsideTunnelSublayer, filter, flags, users, pin); err != nil {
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

func addTrafficBlockFilter(engine windows.Handle, key, sublayer windows.GUID, filter outsideTunnelFilter, flags uint32, users map[string]*userSD, pin *runtime.Pinner) error {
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
	layer, err := outsideTunnelLayer(filter.Layer)
	if err != nil {
		return err
	}
	built := trafficBlockWFPFilter(key, name, flags, layer, filter.Weight, action)
	built.SubLayerKey = sublayer
	fw := &built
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

func trafficBlockWFPFilter(key windows.GUID, name *uint16, flags uint32, layer windows.GUID, weight uint8, action uint32) fwpmFilter {
	filter := fwpmFilter{
		FilterKey:   key,
		DisplayData: fwpmDisplayData{Name: name},
		Flags:       flags,
		LayerKey:    layer,
		SubLayerKey: outsideTunnelSublayer,
		WeightType:  fwpUint8Type,
		WeightValue: uint64(weight),
		ActionType:  action,
	}
	if flags&(fwpmFilterFlagPersistent|fwpmFilterFlagBoottime) != 0 {
		filter.ProviderKey = &outsideTunnelProvider
	}
	return filter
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
	case outsideTunnelFrame:
		return layerInboundMACFrameEthernet, nil
	case outsideTunnelSegment4:
		return layerOutboundTransportV4, nil
	case outsideTunnelSegment6:
		return layerOutboundTransportV6, nil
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
		m.luidCond(conditionIPLocalInterface, c.LUID)
	case "nextHop":
		m.luidCond(conditionIPNextHopInterface, c.LUID)
	case "arrival":
		m.luidCond(conditionIPArrivalInterface, c.LUID)
	case "connectorless":
		m.inlineCond(conditionL2Flags, fwpMatchFlagsNoneSet, fwpUint32Type, fwpL2ConnectorPresent)
	case "etherType":
		value, err := strconv.ParseUint(c.Text, 0, 16)
		if err != nil {
			return err
		}
		m.inlineCond(conditionEtherType, fwpMatchEqual, fwpUint16Type, uint32(value))
	case "interfaceMAC":
		if len(c.Raw) != 6 {
			return errors.New("the frame permit requires a six-byte interface MAC address")
		}
		mac := new([6]byte)
		copy(mac[:], c.Raw)
		m.point(conditionInterfaceMACAddress, fwpMatchEqual, fwpByteArray6Type, unsafe.Pointer(mac), mac)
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

func (m *filterMem) luidCond(field windows.GUID, value uint64) {
	luid := new(uint64)
	*luid = value
	m.point(field, fwpMatchEqual, fwpUint64Type, unsafe.Pointer(luid), luid)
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
