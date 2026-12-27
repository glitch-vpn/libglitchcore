//go:build windows

package core

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// Windows Filtering Platform declarations shared by the hotspot's per-client
// block and the traffic block. The layouts are those of fwpmtypes.h and
// fwptypes.h on a 64-bit Windows; the sizes are asserted in the tests.

var (
	fwpuclnt                    = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen          = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose         = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin    = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit   = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort    = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd         = fwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderGetByKey    = fwpuclnt.NewProc("FwpmProviderGetByKey0")
	procFwpmProviderDeleteByKey = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd         = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd           = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterGetByKey      = fwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFwpmFilterDeleteBy      = fwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterDeleteByKey   = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmFreeMemory          = fwpuclnt.NewProc("FwpmFreeMemory0")
	procRtlMoveMemory           = windows.NewLazySystemDLL("kernel32.dll").NewProc("RtlMoveMemory")

	layerInboundMACFrameEthernet = windows.GUID{Data1: 0xeffb7edb, Data2: 0x0055, Data3: 0x4f9a, Data4: [8]byte{0xa2, 0x31, 0x4f, 0xf8, 0x13, 0x1a, 0xd1, 0x91}}
	conditionInterfaceIndex      = windows.GUID{Data1: 0x667fd755, Data2: 0xd695, Data3: 0x434a, Data4: [8]byte{0x8a, 0xf5, 0xd3, 0x83, 0x5a, 0x12, 0x59, 0xbc}}
	conditionMACRemoteAddress    = windows.GUID{Data1: 0x408f2ed4, Data2: 0x3a70, Data3: 0x4b4d, Data4: [8]byte{0x92, 0xa6, 0x41, 0x5a, 0xc2, 0x0e, 0x2f, 0x12}}

	conditionInterfaceMACAddress = windows.GUID{Data1: 0xf6e63dce, Data2: 0x1f4b, Data3: 0x4c6b, Data4: [8]byte{0xb6, 0xef, 0x11, 0x65, 0xe7, 0x1f, 0x8e, 0xe7}}
	conditionEtherType           = windows.GUID{Data1: 0xfd08948d, Data2: 0xa219, Data3: 0x4d52, Data4: [8]byte{0xbb, 0x98, 0x1a, 0x55, 0x40, 0xee, 0x7b, 0x4e}}
	conditionL2Flags             = windows.GUID{Data1: 0x7bc43cbf, Data2: 0x37ba, Data3: 0x45f1, Data4: [8]byte{0xb7, 0x4a, 0x82, 0xff, 0x51, 0x8e, 0xeb, 0x10}}

	layerALEAuthConnectV4    = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerALEAuthRecvAcceptV4 = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	layerALEAuthConnectV6    = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	layerALEAuthRecvAcceptV6 = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}
	layerOutboundTransportV4 = windows.GUID{Data1: 0x09e61aea, Data2: 0xd214, Data3: 0x46e2, Data4: [8]byte{0x9b, 0x21, 0xb2, 0x6b, 0x0b, 0x2f, 0x28, 0xc8}}
	layerOutboundTransportV6 = windows.GUID{Data1: 0xe1735bde, Data2: 0x013f, Data3: 0x4655, Data4: [8]byte{0xb3, 0x51, 0xa4, 0x9e, 0x15, 0x76, 0x2d, 0xf0}}

	conditionIPLocalInterface   = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	conditionIPArrivalInterface = windows.GUID{Data1: 0x618a9b6d, Data2: 0x386b, Data3: 0x4136, Data4: [8]byte{0xad, 0x6e, 0xb5, 0x15, 0x87, 0xcf, 0xb1, 0xcd}}
	conditionIPNextHopInterface = windows.GUID{Data1: 0x93ae8f5b, Data2: 0x7f6f, Data3: 0x4719, Data4: [8]byte{0x98, 0xc8, 0x14, 0xe9, 0x74, 0x29, 0xef, 0x04}}

	conditionIPRemoteAddress = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	conditionIPLocalAddress  = windows.GUID{Data1: 0xd9ee00de, Data2: 0xc1ef, Data3: 0x4617, Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57}}
	conditionIPProtocol      = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	conditionIPLocalPort     = windows.GUID{Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f, Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}
	conditionIPRemotePort    = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	conditionALEAppID        = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	conditionALEUserID       = windows.GUID{Data1: 0xaf043a0a, Data2: 0xb34d, Data3: 0x4f86, Data4: [8]byte{0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66}}
	conditionFlags           = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
)

const (
	fwpmSessionFlagDynamic                = 0x1
	fwpmProviderFlagPersistent            = 0x1
	fwpmSublayerFlagPersistent            = 0x1
	fwpmFilterFlagPersistent              = 0x1
	fwpmFilterFlagBoottime                = 0x2
	fwpmFilterFlagClearActionRight        = 0x8
	fwpmFilterFlagDisabled                = 0x20
	rpcAuthnWinNT                         = 10
	fwpMatchEqual                         = 0
	fwpMatchFlagsAllSet                   = 6
	fwpMatchFlagsNoneSet                  = 8
	fwpL2ConnectorPresent                 = 0x80
	fwpUint8Type                          = 1
	fwpUint16Type                         = 2
	fwpUint32Type                         = 3
	fwpUint64Type                         = 4
	fwpByteArray16Type                    = 11
	fwpByteBlobType                       = 12
	fwpSecurityDescriptorType             = 14
	fwpByteArray6Type                     = 18
	fwpV4AddrMaskType                     = 0x100
	fwpV6AddrMaskType                     = 0x101
	fwpActionBlock                        = 0x1001
	fwpActionPermit                       = 0x1002
	fwpConditionFlagIsLoopback            = 0x1
	fwpActrlMatchFilter                   = 1
	wfpBlockSubLayerWeight                = 0xFFFF
	fwpEFilterNotFound             uint32 = 0x80320003
	fwpEProviderNotFound           uint32 = 0x80320005
	fwpESublayerNotFound           uint32 = 0x80320007
	fwpENotFound                   uint32 = 0x80320008
	fwpEAlreadyExists              uint32 = 0x80320009
	fwpEWrongSession               uint32 = 0x8032000C
)

type fwpmDisplayData struct {
	Name        *uint16
	Description *uint16
}

type fwpmSession struct {
	SessionKey           windows.GUID
	DisplayData          fwpmDisplayData
	Flags                uint32
	TxnWaitTimeoutMillis uint32
	ProcessID            uint32
	_                    uint32
	SID                  uintptr
	Username             *uint16
	KernelMode           int32
	_                    uint32
}

type fwpmProvider struct {
	ProviderKey      windows.GUID
	DisplayData      fwpmDisplayData
	Flags            uint32
	_                uint32
	ProviderDataSize uint32
	_                uint32
	ProviderData     uintptr
	ServiceName      *uint16
}

type fwpmSubLayer struct {
	SubLayerKey      windows.GUID
	DisplayData      fwpmDisplayData
	Flags            uint32
	_                uint32
	ProviderKey      *windows.GUID
	ProviderDataSize uint32
	_                uint32
	ProviderData     uintptr
	Weight           uint16
	_                [6]byte
}

// fwpmFilterCondition is one FWPM_FILTER_CONDITION0. Value is the union: an
// integer the union holds inline (FWP_UINT8, FWP_UINT16, FWP_UINT32 in the low
// bytes), or the address of a value that stays pinned until FwpmFilterAdd0
// returns. An integer is never stored as an unsafe.Pointer.
type fwpmFilterCondition struct {
	FieldKey  windows.GUID
	MatchType uint32
	_         uint32
	ValueType uint32
	_         uint32
	Value     uintptr
}

// fwpmFilterConditionUint32 is the same layout with a value the union holds
// inline.
type fwpmFilterConditionUint32 struct {
	FieldKey  windows.GUID
	MatchType uint32
	_         uint32
	ValueType uint32
	_         uint32
	Value     uint32
	_         uint32
}

// fwpByteBlob is FWP_BYTE_BLOB. FwpmGetAppIdFromFileName0 allocates one.
type fwpByteBlob struct {
	Size uint32
	_    uint32
	Data *byte
}

// fwpV4AddrAndMask is FWP_V4_ADDR_AND_MASK. Addr and Mask are the integer
// values WireGuard's firewall stores: the address octets in big-endian order.
type fwpV4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

// fwpV6AddrAndMask is FWP_V6_ADDR_AND_MASK.
type fwpV6AddrAndMask struct {
	Addr   [16]byte
	Prefix uint8
}

// macFrameConditions is the two conditions of a block, one after the other as
// the filter reads them.
type macFrameConditions struct {
	mac       fwpmFilterCondition
	hotspotIf fwpmFilterConditionUint32
}

type fwpmFilter struct {
	FilterKey           windows.GUID
	DisplayData         fwpmDisplayData
	Flags               uint32
	_                   uint32
	ProviderKey         *windows.GUID
	ProviderDataSize    uint32
	_                   uint32
	ProviderData        uintptr
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	WeightType          uint32
	_                   uint32
	WeightValue         uint64
	NumFilterConditions uint32
	_                   uint32
	FilterCondition     *fwpmFilterCondition
	ActionType          uint32
	ActionFilterType    windows.GUID
	_                   uint32
	RawContext          uint64
	_                   uint64
	Reserved            uintptr
	FilterID            uint64
	EffectiveWeightType uint32
	_                   uint32
	EffectiveWeight     uint64
}

func fwpmError(call string, result uintptr) error {
	if result == 0 {
		return nil
	}
	return fmt.Errorf("%s: 0x%08X", call, uint32(result))
}

func fwpmStatus(result uintptr) uint32 {
	return uint32(result)
}
