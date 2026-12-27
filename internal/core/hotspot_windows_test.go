//go:build windows

package core

import (
	"net"
	"regexp"
	"strings"
	"testing"
	"unsafe"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestWFPKeysMatchTheHeaders(t *testing.T) {
	for name, got := range map[string][2]string{
		"FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET": {layerInboundMACFrameEthernet.String(), "{EFFB7EDB-0055-4F9A-A231-4FF8131AD191}"},
		"FWPM_LAYER_OUTBOUND_TRANSPORT_V4":      {layerOutboundTransportV4.String(), "{09E61AEA-D214-46E2-9B21-B26B0B2F28C8}"},
		"FWPM_LAYER_OUTBOUND_TRANSPORT_V6":      {layerOutboundTransportV6.String(), "{E1735BDE-013F-4655-B351-A49E15762DF0}"},
		"FWPM_CONDITION_INTERFACE_MAC_ADDRESS":  {conditionInterfaceMACAddress.String(), "{F6E63DCE-1F4B-4C6B-B6EF-1165E71F8EE7}"},
		"FWPM_CONDITION_ETHER_TYPE":             {conditionEtherType.String(), "{FD08948D-A219-4D52-BB98-1A5540EE7B4E}"},
		"FWPM_CONDITION_L2_FLAGS":               {conditionL2Flags.String(), "{7BC43CBF-37BA-45F1-B74A-82FF518EEB10}"},
		"FWPM_CONDITION_INTERFACE_INDEX":        {conditionInterfaceIndex.String(), "{667FD755-D695-434A-8AF5-D3835A1259BC}"},
		"FWPM_CONDITION_MAC_REMOTE_ADDRESS":     {conditionMACRemoteAddress.String(), "{408F2ED4-3A70-4B4D-92A6-415AC20E2F12}"},
	} {
		if got[0] != got[1] {
			t.Errorf("%s = %s, fwpmu.h says %s", name, got[0], got[1])
		}
	}
}

// FWP_DATA_TYPE of fwptypes.h: FWP_UINT32 follows FWP_EMPTY, FWP_UINT8 and
// FWP_UINT16, and FWP_BYTE_ARRAY6_TYPE follows FWP_UNICODE_STRING_TYPE.
func TestWFPValueTypesMatchTheHeaders(t *testing.T) {
	for name, got := range map[string][2]uint32{
		"FWP_UINT32":           {fwpUint32Type, 3},
		"FWP_BYTE_ARRAY6_TYPE": {fwpByteArray6Type, 18},
	} {
		if got[0] != got[1] {
			t.Errorf("%s = %d, fwptypes.h says %d", name, got[0], got[1])
		}
	}
	if fwpmFilterFlagDisabled != 0x20 {
		t.Errorf("FWPM_FILTER_FLAG_DISABLED = %#x, fwpmtypes.h says 0x20", fwpmFilterFlagDisabled)
	}
}

func TestWFPStructSizesMatchTheHeaders(t *testing.T) {
	for name, got := range map[string][2]uintptr{
		"FWPM_SESSION0":                   {unsafe.Sizeof(fwpmSession{}), 72},
		"FWPM_PROVIDER0":                  {unsafe.Sizeof(fwpmProvider{}), 64},
		"FWPM_SUBLAYER0":                  {unsafe.Sizeof(fwpmSubLayer{}), 72},
		"FWPM_FILTER_CONDITION0":          {unsafe.Sizeof(fwpmFilterCondition{}), 40},
		"FWPM_FILTER_CONDITION0 (uint32)": {unsafe.Sizeof(fwpmFilterConditionUint32{}), 40},
		"two conditions":                  {unsafe.Sizeof(macFrameConditions{}), 80},
		"FWPM_FILTER0":                    {unsafe.Sizeof(fwpmFilter{}), 200},
	} {
		if got[0] != got[1] {
			t.Errorf("%s is %d bytes, want %d", name, got[0], got[1])
		}
	}
	var filter fwpmFilter
	for name, got := range map[string][2]uintptr{
		"layerKey":        {unsafe.Offsetof(filter.LayerKey), 64},
		"subLayerKey":     {unsafe.Offsetof(filter.SubLayerKey), 80},
		"weightValue":     {unsafe.Offsetof(filter.WeightValue), 104},
		"filterCondition": {unsafe.Offsetof(filter.FilterCondition), 120},
		"actionType":      {unsafe.Offsetof(filter.ActionType), 128},
		"rawContext":      {unsafe.Offsetof(filter.RawContext), 152},
		"reserved":        {unsafe.Offsetof(filter.Reserved), 168},
		"filterId":        {unsafe.Offsetof(filter.FilterID), 176},
	} {
		if got[0] != got[1] {
			t.Errorf("fwpmFilter.%s is at %d, want %d", name, got[0], got[1])
		}
	}
}

func TestClientBlockerWithoutDevicesOpensNothing(t *testing.T) {
	var blocker clientBlocker
	if err := blocker.set(0, nil); err != nil {
		t.Fatal(err)
	}
	if err := blocker.set(9, []net.HardwareAddr{}); err != nil {
		t.Fatal(err)
	}
	if blocker.engine != 0 {
		t.Error("an engine session was opened for no devices")
	}
}

func TestICSSnapshotIsStaleOnlyForANameOfAGoneAdapter(t *testing.T) {
	present := map[string]bool{"{A}": true, "{B}": true}
	for name, tc := range map[string]struct {
		snapshot icsSnapshot
		stale    bool
	}{
		"clean":                    {icsSnapshot{present: present}, false},
		"flag of a present one":    {icsSnapshot{present: present, flags: []homeNetFlag{{guid: "{A}", public: true}}}, false},
		"flag of a gone one":       {icsSnapshot{present: present, flags: []homeNetFlag{{guid: "{A}", public: true}, {guid: "{X}", private: true}}}, true},
		"preferred present":        {icsSnapshot{present: present, preferredPublic: "{B}"}, false},
		"preferred gone":           {icsSnapshot{present: present, preferredPublic: "{X}"}, true},
		"neither flag nor setting": {icsSnapshot{present: map[string]bool{}}, false},
	} {
		if got := tc.snapshot.stale(); got != tc.stale {
			t.Errorf("%s: stale = %t, want %t", name, got, tc.stale)
		}
	}
}

func TestNormalizedGUIDReadsAWMIReference(t *testing.T) {
	reference := `\PC\root\Microsoft\HomeNet:HNet_Connection.Guid="{0a1b2c3d-0000-4000-8000-0123456789ab}"`
	if got, want := normalizedGUID(reference), "{0A1B2C3D-0000-4000-8000-0123456789AB}"; got != want {
		t.Errorf("normalizedGUID = %q, want %q", got, want)
	}
}

// The reads need no elevation and change nothing.
func TestWindowsHotspotOSReadsWithoutElevation(t *testing.T) {
	os := &windowsHotspotOS{}
	if !os.SharingAvailable() {
		t.Skip("HNetCfgClient.dll's sharing exports are absent on this Windows")
	}
	if _, _, err := os.SharedPair(); err != nil {
		t.Fatal(err)
	}
}

// The tunnel's adapter is found by a GUID its name fixes: the same two the sing-tun
// fork's own generator gives these names.
func TestAdapterGUIDIsFixedByTheName(t *testing.T) {
	for name, want := range map[string]string{
		"GlitchVPNMeta": "{6098DEC3-A4BD-A2DD-A2B5-486DD6EB6315}",
		"GlitchVPN":     "{A7DD3E51-E109-8B19-9263-C9109EB82BF5}",
	} {
		if got := adapterGUID(name).String(); !strings.EqualFold(got, want) {
			t.Errorf("adapterGUID(%q) = %s, want %s", name, got, want)
		}
	}
	if desktopAdapterName != "GlitchVPN" {
		t.Errorf("the desktop adapter is %q, and the vector above is for GlitchVPN", desktopAdapterName)
	}
}

// wifiDirectDescription is the English description the driver gives the adapters
// themselves; the filter interfaces layered on them carry it with a suffix.
var wifiDirectDescription = regexp.MustCompile(`^Microsoft Wi-Fi Direct Virtual Adapter( #\d+)?$`)

// The hotspot's adapters are named by the driver's component, from a key only
// an administrator can change. The driver's own description, which this test
// reads as an oracle and the code never does, says which adapters those are on
// this machine; a machine with none skips.
func TestWifiDirectAdaptersAreFoundByTheirDriversComponent(t *testing.T) {
	adapters, err := allAdapters()
	if err != nil {
		t.Fatal(err)
	}
	wantGUIDs := map[string]bool{}
	wantUp := map[uint32]bool{}
	for _, adapter := range adapters {
		if wifiDirectDescription.MatchString(adapter.Description()) {
			wantGUIDs[strings.ToUpper(adapter.AdapterName())] = true
			if adapter.OperStatus == winipcfg.IfOperStatusUp {
				wantUp[adapter.IfIndex] = true
			}
		}
	}
	if len(wantGUIDs) == 0 {
		t.Skip("no Wi-Fi Direct virtual adapter is installed on this machine")
	}

	guids, err := wifiDirectAdapterGUIDs()
	if err != nil {
		t.Fatalf("the network class's key is not readable: %v", err)
	}
	for guid := range wantGUIDs {
		if !guids[guid] {
			t.Errorf("%s is a Wi-Fi Direct adapter and was not found by its component id", guid)
		}
	}
	for guid := range guids {
		if !wantGUIDs[guid] {
			t.Errorf("%s was found by its component id and is no Wi-Fi Direct adapter", guid)
		}
	}

	up, err := (&windowsHotspotOS{}).HotspotAdapters()
	if err != nil {
		t.Fatalf("HotspotAdapters: %v", err)
	}
	if len(up) != len(wantUp) {
		t.Errorf("HotspotAdapters = %v, want the %d that are up", up, len(wantUp))
	}
	for _, index := range up {
		if !wantUp[index] {
			t.Errorf("interface %d is listed as up and is not", index)
		}
	}
}

// IsUp is the interface's operational state.
func TestIsUpIsTheOperationalState(t *testing.T) {
	adapters, err := allAdapters()
	if err != nil {
		t.Fatal(err)
	}
	os := &windowsHotspotOS{}
	for _, adapter := range adapters {
		if adapter.IfIndex == 0 {
			continue
		}
		if got, want := os.IsUp(adapter.IfIndex), adapter.OperStatus == winipcfg.IfOperStatusUp; got != want {
			t.Errorf("IsUp(%d, %s) = %t, want %t", adapter.IfIndex, adapter.AdapterName(), got, want)
		}
	}
}

// A kept adapter between sessions is disconnected and no tunnel; one a session
// runs on is up.
func TestAnIdleKeptAdapterIsNotATunnel(t *testing.T) {
	for status, want := range map[winipcfg.IfOperStatus]bool{
		winipcfg.IfOperStatusUp:             true,
		winipcfg.IfOperStatusDown:           false,
		winipcfg.IfOperStatusNotPresent:     false,
		winipcfg.IfOperStatusLowerLayerDown: false,
	} {
		if got := carriesSession(&winipcfg.IPAdapterAddresses{OperStatus: status}); got != want {
			t.Errorf("carriesSession(status %d) = %t, want %t", status, got, want)
		}
	}
}

// IsPhysical excludes both Wintun devices and loopback interfaces.
func TestIsPhysicalExcludesWintunAndLoopback(t *testing.T) {
	adapters, err := allAdapters()
	if err != nil {
		t.Fatal(err)
	}
	tunnel := adapterGUID(desktopAdapterName).String()
	sink := adapterGUID(trafficBlockSinkName).String()
	os := &windowsHotspotOS{}
	sawLoopback, sawDown := false, false
	for _, adapter := range adapters {
		if adapter.IfIndex == 0 {
			continue
		}
		want := adapter.IfType != winipcfg.IfTypeSoftwareLoopback && !strings.EqualFold(adapter.AdapterName(), tunnel) && !strings.EqualFold(adapter.AdapterName(), sink)
		if got := os.IsPhysical(adapter.IfIndex); got != want {
			t.Errorf("IsPhysical(%d, %s, type %d) = %t, want %t", adapter.IfIndex, adapter.AdapterName(), adapter.IfType, got, want)
		}
		sawLoopback = sawLoopback || adapter.IfType == winipcfg.IfTypeSoftwareLoopback
		sawDown = sawDown || adapter.OperStatus != winipcfg.IfOperStatusUp
	}
	if !sawLoopback {
		t.Log("no loopback interface here: that half is not exercised")
	}
	if !sawDown {
		t.Log("no interface that is down here: that half is not exercised")
	}
	for _, index := range []uint32{0, 4000000000} {
		if os.IsPhysical(index) {
			t.Errorf("IsPhysical(%d) is true for an interface that does not exist", index)
		}
	}
}

// Only what names an adapter that is gone is the repair's to touch.
func TestICSRepairTouchesOnlyNamesOfGoneAdapters(t *testing.T) {
	snapshot := icsSnapshot{present: map[string]bool{"{A}": true}}
	if snapshot.namesGoneAdapter("{A}") {
		t.Error("a present adapter was taken for a gone one")
	}
	if !snapshot.namesGoneAdapter("{X}") {
		t.Error("a gone adapter was not found")
	}
}
