package core

import "net/netip"

// fakeAddressBooks name the addresses each engine's fake-ip pools have given
// out. An app keeps an address for as long as it likes, so a pool outlives its
// session, whichever engine and DNS mode come next, and goes with the process;
// its size is what bounds it. The engines' pools share no address.
var fakeAddressBooks []func(netip.Addr) (string, bool)

// fakeAddressName is the name addr was given out for.
func fakeAddressName(addr netip.Addr) (string, bool) {
	for _, book := range fakeAddressBooks {
		if name, ok := book(addr.Unmap()); ok {
			return name, true
		}
	}
	return "", false
}
