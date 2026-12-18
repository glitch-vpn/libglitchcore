package core

import (
	"net/netip"

	"golang.org/x/sys/windows"
)

// systemCarriesIPv6 checks the interface the direct socket will use.
func systemCarriesIPv6(destination netip.Addr, interfaceName string) bool {
	if onLink := interfaceHolding(destination); onLink != "" && (interfaceName == "" || interfaceName == onLink) {
		return true
	}
	if interfaceName == "" {
		adapter, err := physicalDefault()
		if err != nil {
			return false
		}
		interfaceName = adapter.name
	}
	_, err := physicalDefaultOn(windows.AF_INET6, interfaceName)
	return err == nil
}
