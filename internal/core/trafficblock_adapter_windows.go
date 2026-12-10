package core

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

func trafficBlockInterfaceMAC(luid winipcfg.LUID) [6]byte {
	if luid != 0 {
		if row, err := luid.Interface(); err == nil {
			return ethernetMAC(row.PhysicalAddress())
		}
	}
	return [6]byte{}
}

func ethernetMAC(address []byte) (mac [6]byte) {
	if len(address) == len(mac) {
		copy(mac[:], address)
	}
	return mac
}

func trafficBlockUplinkMACs() ([][6]byte, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	var macs [][6]byte
	for _, route := range routes {
		if !trafficBlockUplinkRoute(route) {
			continue
		}
		row, err := route.InterfaceLUID.Interface()
		if err != nil || row.InterfaceAndOperStatusFlags&winipcfg.IAOSFConnectorPresent != 0 {
			continue
		}
		if mac := ethernetMAC(row.PhysicalAddress()); mac != ([6]byte{}) {
			macs = append(macs, mac)
		}
	}
	slices.SortFunc(macs, func(a, b [6]byte) int { return strings.Compare(string(a[:]), string(b[:])) })
	return slices.Compact(macs), nil
}

func trafficBlockUplinkRoute(route winipcfg.MibIPforwardRow2) bool {
	destination := route.DestinationPrefix.Prefix()
	gateway := route.NextHop.Addr()
	return destination.Bits() == 0 && destination.Addr().Is4() &&
		gateway.Is4() && !gateway.IsUnspecified() && route.Origin != winipcfg.RouteOriginRouterAdvertisement
}

func openTrafficBlockFramePermit() (func(), error) {
	name, _ := windows.UTF16PtrFromString("GlitchVpnCore parked adapter permit")
	session := fwpmSession{Flags: fwpmSessionFlagDynamic, DisplayData: fwpmDisplayData{Name: name}}
	var engine windows.Handle
	result, _, _ := procFwpmEngineOpen.Call(0, rpcAuthnWinNT, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine)))
	runtime.KeepAlive(session)
	if err := fwpmError("FwpmEngineOpen0", result); err != nil {
		return nil, err
	}
	closePermit := func() { procFwpmEngineClose.Call(uintptr(engine)) }
	key := trafficBlockFilterGUID(trafficBlockGUIDFramePermit, 0)
	if err := addTrafficBlockFilter(engine, key, outsideTunnelSublayer, trafficBlockFramePermit(), 0, nil, nil); err != nil {
		closePermit()
		return nil, err
	}
	return closePermit, nil
}

func stopServiceForTrafficBlockRepair() error {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(manager)
	name, _ := windows.UTF16PtrFromString(trafficBlockServiceName)
	service, err := windows.OpenService(manager, name, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(service)
	var status windows.SERVICE_STATUS
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if err := windows.QueryServiceStatus(service, &status); err != nil {
			return err
		}
		if status.CurrentState == windows.SERVICE_STOPPED {
			return nil
		}
		if status.ControlsAccepted&windows.SERVICE_ACCEPT_STOP != 0 {
			if err := windows.ControlService(service, windows.SERVICE_CONTROL_STOP, &status); err != nil &&
				!errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) && !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
				return fmt.Errorf("stop %s for traffic block repair: %w", trafficBlockServiceName, err)
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("the service did not stop for traffic block repair")
}

var (
	trafficBlockSCM          = windows.NewLazySystemDLL("sechost.dll")
	subscribeServiceChange   = trafficBlockSCM.NewProc("SubscribeServiceChangeNotifications")
	unsubscribeServiceChange = trafficBlockSCM.NewProc("UnsubscribeServiceChangeNotifications")
)

// FwpmBfeStateSubscribeChanges0 is a kernel API. The service observes BFE
// through the Service Control Manager.
func subscribeTrafficBlockBFE(changed func()) (func(), error) {
	if err := subscribeServiceChange.Find(); err != nil {
		return nil, err
	}
	if err := unsubscribeServiceChange.Find(); err != nil {
		return nil, err
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(manager)
	name, _ := windows.UTF16PtrFromString("BFE")
	service, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil, err
	}
	callback := windows.NewCallback(func(mask, _ uintptr) uintptr {
		const stoppedOrRunning = windows.SERVICE_NOTIFY_STOPPED | windows.SERVICE_NOTIFY_RUNNING
		if mask&stoppedOrRunning != 0 {
			changed()
		}
		return 0
	})
	const statusChange = 2 // SC_EVENT_STATUS_CHANGE
	var subscription uintptr
	result, _, _ := subscribeServiceChange.Call(uintptr(service), statusChange, callback, 0, uintptr(unsafe.Pointer(&subscription)))
	if result != 0 {
		windows.CloseServiceHandle(service)
		return nil, windows.Errno(result)
	}
	return func() {
		unsubscribeServiceChange.Call(subscription)
		windows.CloseServiceHandle(service)
	}, nil
}

func watchTrafficBlock(ctx context.Context, syncBlock func(context.Context)) {
	changes := make(chan struct{}, 1)
	bfe := make(chan struct{}, 1)
	notify := func(channel chan<- struct{}) {
		select {
		case channel <- struct{}{}:
		default:
		}
	}
	routes, err := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, _ *winipcfg.MibIPforwardRow2) {
		notify(changes)
	})
	if err != nil {
		logfmt.Errorf("[traffic] watch routes: %v", err)
	} else {
		defer routes.Unregister()
	}
	interfaces, err := winipcfg.RegisterInterfaceChangeCallback(func(_ winipcfg.MibNotificationType, _ *winipcfg.MibIPInterfaceRow) {
		notify(changes)
	})
	if err != nil {
		logfmt.Errorf("[traffic] watch interfaces: %v", err)
	} else {
		defer interfaces.Unregister()
	}
	stopBFE, err := subscribeTrafficBlockBFE(func() { notify(bfe) })
	if err != nil {
		logfmt.Errorf("[traffic] watch BFE: %v", err)
	} else {
		defer stopBFE()
	}

	syncBlock(ctx)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	debounce := time.NewTimer(100 * time.Millisecond)
	debounce.Stop()
	defer debounce.Stop()
	var scheduled <-chan time.Time
	for {
		refresh := false
		select {
		case <-ctx.Done():
			return
		case <-bfe:
			trafficBlockMu.Lock()
			blockAdapter.pause()
			blockAdapter.rulesReady = false
			trafficBlockMu.Unlock()
			syncBlock(ctx)
			continue
		case <-changes:
			if scheduled == nil {
				debounce.Reset(100 * time.Millisecond)
				scheduled = debounce.C
			}
			continue
		case <-scheduled:
			scheduled = nil
			refresh = true
		case <-tick.C:
			// Also check the uplink set when a notification was missed.
			refresh = true
		}
		trafficBlockMu.Lock()
		if heldOn() {
			before := fmt.Sprint(blockAdapter.problem)
			after := blockAdapter.reconcile(true, time.Now())
			if before != fmt.Sprint(after) {
				publishTrafficBlockLocked(true, trafficBlock.local, nil, false)
			}
			if refresh {
				refreshTrafficBlockInterfacesLocked()
			}
		}
		trafficBlockMu.Unlock()
	}
}
