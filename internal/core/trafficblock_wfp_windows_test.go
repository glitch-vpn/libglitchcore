//go:build windows && wfpblock

package core

import (
	"encoding/binary"
	"errors"
	"runtime"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWFPFrameFiltersAndDynamicOwnership(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	observer, err := openStaticWFP()
	if err != nil {
		t.Fatal(err)
	}
	defer procFwpmEngineClose.Call(uintptr(observer))

	session := fwpmSession{Flags: fwpmSessionFlagDynamic}
	var owner windows.Handle
	result, _, _ := procFwpmEngineOpen.Call(0, rpcAuthnWinNT, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&owner)))
	if err := fwpmError("FwpmEngineOpen0", result); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if owner != 0 {
			procFwpmEngineClose.Call(uintptr(owner))
		}
	}()
	layerKey, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	name, _ := windows.UTF16PtrFromString("Glitch test frame sublayer")
	layer := fwpmSubLayer{SubLayerKey: layerKey, DisplayData: fwpmDisplayData{Name: name}, Weight: 1}
	result, _, _ = procFwpmSubLayerAdd.Call(uintptr(owner), uintptr(unsafe.Pointer(&layer)), 0)
	runtime.KeepAlive(layer)
	if err := fwpmError("FwpmSubLayerAdd0", result); err != nil {
		t.Fatal(err)
	}

	// Restrict every filter to an unused, randomly generated interface MAC.
	mac := [6]byte{0x02, byte(layerKey.Data1), byte(layerKey.Data1 >> 8),
		byte(layerKey.Data1 >> 16), byte(layerKey.Data2), byte(layerKey.Data3)}
	scope := outsideTunnelCondition{Field: "interfaceMAC", Raw: mac[:]}
	for _, filter := range outsideTunnelFrameFilters(outsideTunnelSpec{}, true) {
		key, err := windows.GenerateGUID()
		if err != nil {
			t.Fatal(err)
		}
		filter.Conditions = append(filter.Conditions, scope)
		if err := addTrafficBlockFilter(owner, key, layerKey, filter, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	permitKey, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	permit := trafficBlockFramePermit()
	permit.Conditions = append(permit.Conditions, scope)
	addPermit := func() {
		t.Helper()
		if err := addTrafficBlockFilter(owner, permitKey, layerKey, permit, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	permitStands := func() bool {
		t.Helper()
		filter, err := readFilterByKey(observer, permitKey)
		if err != nil {
			t.Fatal(err)
		}
		return filter.ActionType == fwpActionPermit
	}
	addPermit()
	// Windows 11 26H2 (26100) lets an administrator delete another dynamic
	// session's filter; the versions before it refuse.
	switch err := deleteTrafficBlockFramePermit(observer, permitKey); {
	case err == nil:
		if permitStands() {
			t.Fatal("the filter stands after another session deleted it")
		}
		addPermit()
	case !errors.Is(err, errTrafficBlockPermitOwned):
		t.Fatalf("deleting another session's filter: %v", err)
	}
	if !permitStands() {
		t.Fatal("the filter does not stand while its session is open")
	}
	result, _, _ = procFwpmEngineClose.Call(uintptr(owner))
	if err := fwpmError("FwpmEngineClose0", result); err != nil {
		t.Fatal(err)
	}
	owner = 0
	if permitStands() {
		t.Fatal("the filter outlived its session")
	}
}

// A permit for 192.0.2.1 on its own provider. It is not the outside-tunnel
// block: a block-all is never installed here. Cleanup runs even when the test
// fails, and the test does not start unless the process is elevated.
func TestWFPStaticFilterAddAndRemove(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	engine, err := openStaticWFP()
	if err != nil {
		t.Fatal(err)
	}
	defer procFwpmEngineClose.Call(uintptr(engine))

	providerKey := windows.GUID{Data1: 0x6c1c7b7e, Data2: 0x0179, Data3: 0x4a6e, Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, 0x77, 0xc3, 0x7e}}
	subLayerKey := windows.GUID{Data1: 0x6c1c7b7e, Data2: 0x0179, Data3: 0x4a6e, Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, 0x77, 0xc3, 0x7f}}
	filterKey := windows.GUID{Data1: 0x6c1c7b7e, Data2: 0x0179, Data3: 0x4a6e, Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, 0x77, 0xc3, 0x7d}}
	remove := func() error {
		return wfpTxn(engine, func() error {
			key := filterKey
			result, _, _ := procFwpmFilterDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)))
			if status := fwpmStatus(result); status != 0 && status != fwpEFilterNotFound && status != fwpENotFound {
				return fwpmError("FwpmFilterDeleteByKey0", result)
			}
			key = subLayerKey
			result, _, _ = procFwpmSubLayerDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)))
			if status := fwpmStatus(result); status != 0 && status != fwpESublayerNotFound && status != fwpENotFound {
				return fwpmError("FwpmSubLayerDeleteByKey0", result)
			}
			key = providerKey
			result, _, _ = procFwpmProviderDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)))
			if status := fwpmStatus(result); status != 0 && status != fwpEProviderNotFound && status != fwpENotFound {
				return fwpmError("FwpmProviderDeleteByKey0", result)
			}
			return nil
		})
	}
	t.Cleanup(func() { _ = remove() })

	addr := binary.BigEndian.Uint32([]byte{192, 0, 2, 1})
	condition := fwpmFilterCondition{
		FieldKey:  conditionIPRemoteAddress,
		MatchType: fwpMatchEqual,
		ValueType: fwpUint32Type,
		Value:     uintptr(addr),
	}
	if err := wfpTxn(engine, func() error {
		name, err := windows.UTF16PtrFromString("GlitchVpnCore wfp test")
		if err != nil {
			return err
		}
		provider := &fwpmProvider{ProviderKey: providerKey, DisplayData: fwpmDisplayData{Name: name}}
		result, _, _ := procFwpmProviderAdd.Call(uintptr(engine), uintptr(unsafe.Pointer(provider)), 0)
		runtime.KeepAlive(provider)
		if fwpmStatus(result) != fwpEAlreadyExists {
			if err := fwpmError("FwpmProviderAdd0", result); err != nil {
				return err
			}
		}
		subLayer := &fwpmSubLayer{
			SubLayerKey: subLayerKey,
			DisplayData: fwpmDisplayData{Name: name},
			ProviderKey: &providerKey,
			Weight:      wfpBlockSubLayerWeight,
		}
		result, _, _ = procFwpmSubLayerAdd.Call(uintptr(engine), uintptr(unsafe.Pointer(subLayer)), 0)
		runtime.KeepAlive(subLayer)
		if fwpmStatus(result) != fwpEAlreadyExists {
			if err := fwpmError("FwpmSubLayerAdd0", result); err != nil {
				return err
			}
		}
		filter := &fwpmFilter{
			FilterKey:           filterKey,
			DisplayData:         fwpmDisplayData{Name: name},
			ProviderKey:         &providerKey,
			LayerKey:            layerALEAuthConnectV4,
			SubLayerKey:         subLayerKey,
			WeightType:          fwpUint8Type,
			WeightValue:         1,
			NumFilterConditions: 1,
			FilterCondition:     &condition,
			ActionType:          fwpActionPermit,
		}
		var id uint64
		result, _, _ = procFwpmFilterAdd.Call(uintptr(engine), uintptr(unsafe.Pointer(filter)), 0, uintptr(unsafe.Pointer(&id)))
		runtime.KeepAlive(filter)
		return fwpmError("FwpmFilterAdd0", result)
	}); err != nil {
		t.Fatal(err)
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
}

const fwpEInUse uint32 = 0x8032000A

// The hold's whole filter set, each filter limited to an interface that does
// not exist, so nothing on the machine is held: BFE takes every one of them
// with the switch off, another session cannot remove them, and closing the
// session, as the end of the process does, leaves none.
func TestWFPHoldBetweenSessionsGoesWithItsSession(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	const noInterface = uint64(0x00FFFFFE00000000)
	mac := [6]byte{0x02, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe}
	filters := betweenSessionsFilters(outsideTunnelSpec{
		ServiceSID: "S-1-5-80-1-2-3-4-5", TunLUID: noInterface, LocalNetworks: true,
		HotspotLUID: noInterface, UplinkMACs: [][6]byte{mac},
	})
	for i, filter := range filters {
		scope := outsideTunnelCondition{Field: "interface", LUID: noInterface}
		if filter.Layer == outsideTunnelFrame {
			scope = outsideTunnelCondition{Field: "interfaceMAC", Raw: mac[:]}
		}
		if !slices.ContainsFunc(filter.Conditions, func(c outsideTunnelCondition) bool { return c.Field == scope.Field }) {
			filters[i].Conditions = append(slices.Clone(filter.Conditions), scope)
		}
	}
	var sublayer windows.GUID
	previous := openFilterSession
	t.Cleanup(func() { openFilterSession = previous })
	openFilterSession = func(flags uint32) (filterSession, error) {
		session, err := openWFPFilterSession(flags)
		if err == nil {
			sublayer = session.sublayer
		}
		return session, err
	}
	lift, err := layDynamicFilters(filters)
	if err != nil {
		t.Fatal(err)
	}
	observer, err := openStaticWFP()
	if err != nil {
		lift()
		t.Fatal(err)
	}
	defer procFwpmEngineClose.Call(uintptr(observer))
	remove := func() uint32 {
		result, _, _ := procFwpmSubLayerDeleteByKey.Call(uintptr(observer), uintptr(unsafe.Pointer(&sublayer)))
		return fwpmStatus(result)
	}
	if status := remove(); status != fwpEWrongSession && status != fwpEInUse {
		lift()
		t.Fatalf("removing the hold from another session: 0x%08X", status)
	}
	lift()
	if status := remove(); status != fwpESublayerNotFound {
		t.Fatalf("the hold outlived its session: 0x%08X", status)
	}
}
