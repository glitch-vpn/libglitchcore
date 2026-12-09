//go:build windows && wfpblock

package core

import (
	"encoding/binary"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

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
