//go:build service && windows

package core

import (
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// ensureTrafficBlockService makes the service one BFE will keep enforcing
// after a reboot: auto-start, depending on BFE, with a per-service SID.
// FWPM_PROVIDER_FLAG_DISABLED is set at BFE start when the provider's service
// is not auto-start, which would drop the persistent filters until someone
// noticed. The SID type takes effect the next time the service starts.
func ensureTrafficBlockService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service config: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(trafficBlockServiceName)
	if err != nil {
		return fmt.Errorf("service config: %w", err)
	}
	defer service.Close()
	cfg, err := service.Config()
	if err != nil {
		return fmt.Errorf("service config: %w", err)
	}
	if cfg.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED {
		sidType := uint32(windows.SERVICE_SID_TYPE_UNRESTRICTED)
		if err := windows.ChangeServiceConfig2(service.Handle, windows.SERVICE_CONFIG_SERVICE_SID_INFO, (*byte)(unsafe.Pointer(&sidType))); err != nil {
			return fmt.Errorf("service sid: %w", err)
		}
	}
	deps := append([]string{}, cfg.Dependencies...)
	hasBFE := false
	for _, dep := range deps {
		if strings.EqualFold(dep, "BFE") {
			hasBFE = true
			break
		}
	}
	if cfg.StartType == windows.SERVICE_AUTO_START && hasBFE {
		return nil
	}
	if !hasBFE {
		deps = append(deps, "BFE")
	}
	block, err := utf16MultiString(deps)
	if err != nil {
		return err
	}
	err = windows.ChangeServiceConfig(service.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_AUTO_START, windows.SERVICE_NO_CHANGE, nil, nil, nil, block, nil, nil, nil)
	runtime.KeepAlive(block)
	if err != nil {
		return fmt.Errorf("service start type: %w", err)
	}
	return nil
}

func utf16MultiString(parts []string) (*uint16, error) {
	var buf []uint16
	for _, part := range parts {
		encoded, err := windows.UTF16FromString(part)
		if err != nil {
			return nil, err
		}
		buf = append(buf, encoded...)
	}
	buf = append(buf, 0)
	return &buf[0], nil
}
