//go:build windows

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	errNotTheServicePipe        = errors.New("the pipe is not the service's")
	errServicePipesNotPublished = errors.New("the service has published no pipes; it is not running")
	errServiceNotRunning        = errors.New("the service is not running")
)

type serviceResponse struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// dialService opens the pipe the service published under valueName, and only
// if LocalSystem or the Administrators group owns it and the service's own
// process serves it. The service binary's repair verb uses it too: repair is
// a second process, and Administrators are admitted on the command pipe.
func dialService(valueName string, timeout time.Duration) (net.Conn, error) {
	pipeName, err := readServicePipeName(valueName)
	if err != nil {
		return nil, err
	}
	conn, err := dialPipeAtIdentification(pipeName, timeout)
	if err != nil {
		return nil, err
	}
	if err := verifyServicePipeOwner(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%s: %w", pipeName, err)
	}
	if err := verifyServicePipeServer(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%s: %w", pipeName, err)
	}
	return conn, nil
}

func readServicePipeName(valueName string) (string, error) {
	key, err := registry.OpenKey(servicePipesLocation.root, servicePipesLocation.path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", errServicePipesNotPublished
	}
	if err != nil {
		return "", fmt.Errorf("read the service's pipe names: %w", err)
	}
	defer key.Close()
	pipeName, _, err := key.GetStringValue(valueName)
	if errors.Is(err, registry.ErrNotExist) {
		return "", errServicePipesNotPublished
	}
	if err != nil {
		return "", fmt.Errorf("read the service's pipe names: %w", err)
	}
	if !strings.HasPrefix(pipeName, servicePipePrefix) {
		return "", fmt.Errorf("the service published %q, which is not a local pipe of its own", pipeName)
	}
	return pipeName, nil
}

func verifyServicePipeOwner(conn net.Conn) error {
	pipe, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("not a named pipe")
	}
	descriptor, err := windows.GetSecurityInfo(windows.Handle(pipe.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read the pipe owner: %w", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("read the pipe owner: %w", err)
	}
	if ownedByTheService(owner) {
		return nil
	}
	return fmt.Errorf("%w: it is owned by %s", errNotTheServicePipe, owner)
}

// ownedByTheService admits the Administrators group too, since LocalSystem
// creates objects with that group as their owner.
func ownedByTheService(owner *windows.SID) bool {
	return owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

var lookUpServiceProcessID = runningServiceProcessID

// runningServiceProcessID asks the service manager with query-status access
// only, which a standard account holds.
func runningServiceProcessID() (uint32, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, fmt.Errorf("open the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(manager)
	name, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return 0, err
	}
	service, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, fmt.Errorf("open the service: %w", err)
	}
	defer windows.CloseServiceHandle(service)
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(service, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed); err != nil {
		return 0, fmt.Errorf("query the service: %w", err)
	}
	if status.ProcessId == 0 {
		return 0, errServiceNotRunning
	}
	return status.ProcessId, nil
}

func verifyServicePipeServer(conn net.Conn) error {
	pipe, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("not a named pipe")
	}
	var serverProcessID uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(pipe.Fd()), &serverProcessID); err != nil {
		return fmt.Errorf("read the pipe's server: %w", err)
	}
	serviceProcessID, err := lookUpServiceProcessID()
	if err != nil {
		return err
	}
	if serverProcessID != serviceProcessID {
		return fmt.Errorf("%w: process %d serves it, and the service runs as process %d", errNotTheServicePipe, serverProcessID, serviceProcessID)
	}
	return nil
}

func callService(action string, payload map[string]any) (serviceResponse, error) {
	conn, err := dialService(commandPipeValueName, 5*time.Second)
	if err != nil {
		return serviceResponse{}, fmt.Errorf("dial command pipe: %w", err)
	}
	defer conn.Close()

	message := map[string]any{"action": action}
	if payload != nil {
		message["payload"] = payload
	}
	if err := json.NewEncoder(conn).Encode(message); err != nil {
		return serviceResponse{}, fmt.Errorf("write command: %w", err)
	}

	var resp serviceResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return serviceResponse{}, fmt.Errorf("read response: %w", err)
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "service reported failure"
		}
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

func serviceSyncTrafficBlock() error {
	_, err := callService("sync_traffic_block", nil)
	return trafficBlockRepairNotify(err)
}

// trafficBlockRepairNotify is what repair reports after the filters are gone.
// A service that is not running has nothing cached to correct.
func trafficBlockRepairNotify(err error) error {
	if err == nil || errors.Is(err, errServiceNotRunning) || errors.Is(err, errServicePipesNotPublished) {
		return nil
	}
	return err
}
