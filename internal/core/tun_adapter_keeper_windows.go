//go:build windows && ((!no_xray && !with_tun2socks) || (!no_mihomo && (no_xray || !with_tun2socks)))

package core

import (
	"errors"
	"fmt"
	"log"
	"strings"

	tun "github.com/metacubex/sing-tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// startDesktopAdapterKeeper keeps the adapter sing-tun creates, under the name
// and identity every session of both engines uses. Both reach the fork's New,
// which starts its session on the kept adapter. It is built only where sing-tun
// drives the TUN: the tun2socks bridge creates the adapter itself, and would
// find the kept one in its way.
func startDesktopAdapterKeeper() *adapterKeeper {
	if useServiceIPC || !windows.GetCurrentProcessToken().IsElevated() {
		return nil
	}
	return startAdapterKeeper(&desktopAdapterGate, func() (keptAdapter, error) {
		return makeAdapter(windowsDesktopAdapter{})
	})
}

// adapterSystem is what Windows does with the desktop adapter.
type adapterSystem interface {
	create() (keptAdapter, error)
	// known is whether the adapter is there, enabled, under its own interface id.
	known() bool
	// removeDevice makes Windows forget the adapter's device and all it keeps of it.
	removeDevice() error
}

// makeAdapter creates the adapter under its own identity. Windows keeps a
// device's interface id and whether it was disabled over its removal and over
// restarts, and gives a device it installed by itself a random id: Wintun
// removes a disabled adapter whenever any program creates another, and Windows
// installs it again at once. A create finds that device, so it is made anew.
func makeAdapter(system adapterSystem) (keptAdapter, error) {
	adapter, err := system.create()
	if errors.Is(err, errAdapterHeld) {
		return nil, err
	}
	if err == nil {
		if system.known() {
			return knownAdapter{adapter, system}, nil
		}
		_ = adapter.Close()
	}
	// This process holds none here, so one that Windows knows is another
	// process's, and the create below fails on it.
	if !system.known() {
		log.Printf("[tun] Windows holds the adapter disabled or under another id, making it anew (create: %v)", err)
		if err := system.removeDevice(); err != nil {
			log.Printf("[tun] adapter's device not removed: %v", err)
		}
	}
	if adapter, err = system.create(); err != nil {
		return nil, err
	}
	if !system.known() {
		log.Printf("[tun] the adapter made anew is still disabled or under another id")
	}
	return knownAdapter{adapter, system}, nil
}

// knownAdapter is usable only while Windows knows it by its own identity.
type knownAdapter struct {
	keptAdapter
	system adapterSystem
}

func (a knownAdapter) Usable() bool { return a.keptAdapter.Usable() && a.system.known() }

type windowsDesktopAdapter struct{}

func (windowsDesktopAdapter) create() (keptAdapter, error) {
	adapter, err := tun.KeepAdapter(desktopAdapterName, desktopTunnelType)
	if errors.Is(err, tun.ErrAdapterHeld) {
		return nil, errAdapterHeld
	}
	if err != nil {
		return nil, err
	}
	return adapter, nil
}

func (windowsDesktopAdapter) known() bool {
	luid, err := desktopTunLUID()
	if err != nil {
		return false
	}
	row, err := winipcfg.LUID(luid).Interface()
	return err == nil && row.AdminStatus == winipcfg.NetIfAdminStatusUp
}

func (windowsDesktopAdapter) removeDevice() error {
	devices, err := windows.SetupDiGetClassDevsEx(nil, `SWD\Wintun`, 0, windows.DIGCF_ALLCLASSES, 0, "")
	if err != nil {
		return fmt.Errorf("list the Wintun devices: %w", err)
	}
	defer devices.Close()
	ours := `SWD\Wintun\` + adapterGUID(desktopAdapterName).String()
	for i := 0; ; i++ {
		device, err := devices.EnumDeviceInfo(i)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read a Wintun device: %w", err)
		}
		if id, err := devices.DeviceInstanceID(device); err == nil && strings.EqualFold(id, ours) {
			return devices.CallClassInstaller(windows.DIF_REMOVE, device)
		}
	}
}
