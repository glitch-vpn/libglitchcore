package core

import "golang.org/x/sys/windows"

// systemCarriesIPv6 reports a physical IPv6 default route. The tunnel's own
// route is not one: physicalDefaultFor skips virtual adapters.
func systemCarriesIPv6(interfaceName string) bool {
	_, err := physicalDefaultOn(windows.AF_INET6, interfaceName)
	return err == nil
}
