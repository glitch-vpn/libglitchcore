package core

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/metacubex/sing/common/control"
	"golang.org/x/sys/windows"
)

// pingWay leads a ping's sockets out by the physical adapter, connected or not,
// so its times are those of this computer's own way to each server.
var pingWay = func() *pinger.Way {
	return &pinger.Way{Lookup: lookUpPingedServer, Interface: pingInterface, InUse: sessionUsesKeysOf}
}

// lookUpPingedServer asks the device's own resolvers and nobody else. A server
// whose name none of them answered for must not read as dead.
func lookUpPingedServer(ctx context.Context, host string) ([]net.IP, error) {
	ips, err := askDeviceForServer(ctx, host, true, deviceLookupLimit)
	if len(ips) != 0 {
		return ips, nil
	}
	if errors.Is(err, errNameRefused) && !errors.Is(err, errNoPhysicalDefault) {
		return nil, err
	}
	return nil, pinger.ErrNotMeasured
}

func pingInterface(address netip.Addr) (string, error) {
	if address.IsLoopback() {
		return "", nil
	}
	name, err := interfaceOutside(address)
	if err != nil || filtersRefuse(name, address) {
		return "", pinger.ErrNotMeasured
	}
	return name, nil
}

// filtersRefuse reports that Windows' filters keep this process from address, as
// the kill switch does outside the service. Connecting a UDP socket asks them and
// sends nothing.
var filtersRefuse = func(interfaceName string, address netip.Addr) bool {
	adapter, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return false
	}
	dialer := net.Dialer{Control: control.BindToInterface(nil, "", adapter.Index)}
	conn, err := dialer.Dial("udp", netip.AddrPortFrom(address, 443).String())
	if err != nil {
		return errors.Is(err, windows.WSAEACCES)
	}
	_ = conn.Close()
	return false
}
